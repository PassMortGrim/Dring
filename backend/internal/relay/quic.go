// Transport QUIC du relais : le même protocole que le WebSocket (0x20
// Noise, 0x10-0x12, annuaire de bundles 0x13/0x14), mais chaque flux
// bidirectionnel d'une connexion QUIC porte sa propre session Noise,
// cadrée par des longueurs u32 big-endian (comme channel.rs côté moteur
// Rust). Établissement rapide et migration de connexion (l'appareil
// change de réseau sans perdre la session) sans rien changer au
// protocole : HandleMessage et HandleBundle sont réutilisés tels quels.
//
// Le serveur présente un certificat auto-signé : TLS 1.3 ne fait
// qu'ouvrir le tunnel (ALPN "dring"), la confidentialité et
// l'authentification restent portées par le canal Noise mutuellement
// authentifié (liaison Ed25519 vérifiée, pseudonyme éphémère, sealed
// sender préservé). L'empreinte SHA-256 du certificat est journalisée
// au démarrage pour l'épinglage côté client (parité avec
// core/src/transport/quic.rs, qui épingle la même empreinte).
package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/PassMortGrim/Dring/backend/internal/noise"
)

// ALPNQuic : protocole applicatif négocié dans TLS 1.3. Client et serveur
// doivent l'annoncer tous les deux (le client Rust devra ajouter le même).
const ALPNQuic = "dring"

// frameMaxQuic : borne de lecture d'une trame cadrée (le Put emporte
// 1+4+enveloppe ; les livraisons multi-enveloppes sont bornées à 2 Mio,
// marge confortable au-dessus des quotas du store).
const frameMaxQuic = MaxEnvelopeSize + (1 << 20)

// QUICRelay : relais QUIC en écoute, miroir de QuicRelay côté Rust.
// Fingerprint : empreinte SHA-256 du certificat auto-signé, à épingler
// côté client. Close arrête l'écoute (les sessions en cours restent
// portées par leurs goroutines jusqu'à leur terme).
type QUICRelay struct {
	Addr        net.Addr
	Fingerprint [32]byte
	Close       func()
}

// StartQUIC démarre le listener QUIC du relais sur addr (ex. ":8443").
// Le protocole Noise est obligatoire sur QUIC : un premier message hors
// 0x20 ferme le flux (le mode clair historique reste au WebSocket).
func StartQUIC(log *slog.Logger, store Store, noiseStatic []byte, addr string) (*QUICRelay, error) {
	if store == nil {
		return nil, errors.New("relay quic : store requis")
	}
	cert, err := certificatAutoSigne()
	if err != nil {
		return nil, err
	}
	listener, err := quic.ListenAddr(addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{ALPNQuic},
		MinVersion:   tls.VersionTLS13,
	}, &quic.Config{
		MaxIdleTimeout:     5 * time.Minute,
		MaxIncomingStreams: 64,
	})
	if err != nil {
		return nil, err
	}
	// Empreinte SHA-256 du DER complet du certificat (épinglage client).
	fingerprint := sha256.Sum256(cert.Certificate[0])
	log.Info("relais QUIC en écoute",
		"addr", listener.Addr().String(),
		"fingerprint", hex.EncodeToString(fingerprint[:]))
	go accepter(listener, log, store, noiseStatic)
	return &QUICRelay{
		Addr:        listener.Addr(),
		Fingerprint: fingerprint,
		Close:       func() { _ = listener.Close() },
	}, nil
}

// accepter : une goroutine par connexion, puis une par flux : les sessions
// Noise sont indépendantes (un flux = un canal, parité avec quic.rs).
func accepter(listener *quic.Listener, log *slog.Logger, store Store, noiseStatic []byte) {
	ctx := context.Background()
	for {
		connexion, err := listener.Accept(ctx)
		if err != nil {
			return // listener fermé : arrêt propre
		}
		go func() {
			for {
				flux, err := connexion.AcceptStream(ctx)
				if err != nil {
					return // connexion fermée par le pair
				}
				go gererFlux(flux, log, store, noiseStatic)
			}
		}()
	}
}

// gererFlux : machine à états d'une session sur un flux, miroir exact du
// handler WebSocket (mêmes étapes, cadrage u32 BE en plus). Chaque
// fermeture hors fin de session est journalisée avec sa raison : la
// Journalisation est en Debug (silencieuse en prod, visible en test).
func gererFlux(flux quic.Stream, log *slog.Logger, store Store, noiseStatic []byte) {
	defer flux.Close()
	fermer := func(raison string, err error) {
		if err != nil {
			log.Debug("relais quic : flux fermé", "raison", raison, "err", err)
			return
		}
		log.Debug("relais quic : flux fermé", "raison", raison)
	}
	var (
		hs              *noise.HandshakeState
		noiseSend       *noise.CipherState
		noiseRecv       *noise.CipherState
		identityChecked bool
	)
	for {
		msg, err := frameRead(flux)
		if err != nil {
			fermer("lecture trame", err)
			return
		}
		log.Debug("relais quic : trame reçue", "octets", len(msg))
		if hs == nil {
			// Premier message : [0x20][msg1 -> e]. Sinon : refusé.
			if len(msg) == 0 || msg[0] != FrameNoise {
				fermer("premier message hors Noise", nil)
				return
			}
			if len(noiseStatic) == 32 {
				hs, err = noise.NewResponderWithStatic(noiseStatic)
			} else {
				hs, err = noise.NewResponder()
			}
			if err != nil {
				fermer("répondeur Noise", err)
				return
			}
			if _, err := hs.ReadMessage(msg[1:]); err != nil {
				fermer("lecture msg1", err)
				return
			}
			reply, err := hs.WriteMessage(nil)
			if err != nil {
				fermer("écriture msg2", err)
				return
			}
			if err := frameWrite(flux, reply); err != nil {
				fermer("envoi msg2", err)
				return
			}
			continue
		}
		if noiseSend == nil {
			// -> s, se : dernier message du handshake.
			if _, err := hs.ReadMessage(msg); err != nil {
				fermer("lecture msg3", err)
				return
			}
			noiseSend, noiseRecv = hs.Split()
			continue
		}
		plaintext, err := noiseRecv.DecryptWithAd(nil, msg)
		if err != nil {
			fermer("déchiffrement", err)
			return
		}
		if !identityChecked {
			// Première charge déchiffrée : pub Ed25519 || signature de la
			// clé Noise statique du client (liaison vérifiée, cf. WS).
			if len(plaintext) != identityMsgLen {
				fermer("liaison d'identité : longueur", nil)
				return
			}
			var signature [ed25519.SignatureSize]byte
			copy(signature[:], plaintext[32:])
			if !ed25519.Verify(ed25519.PublicKey(plaintext[:32]), hs.RemoteStatic(), signature[:]) {
				fermer("liaison d'identité : signature invalide", nil)
				return
			}
			identityChecked = true
			continue
		}
		var clair []byte
		if len(plaintext) > 0 && (plaintext[0] == FrameBundlePut || plaintext[0] == FrameBundleGet) {
			// Annuaire de bundles : traité avant le protocole d'enveloppes.
			reponse, ok := HandleBundle(bundlesQuic, plaintext)
			if !ok {
				fermer("bundle invalide", nil)
				return
			}
			clair = reponse
		} else {
			reponse, ok := HandleMessage(store, plaintext, uint64(time.Now().Unix()))
			if !ok {
				// Message invalide : le relais coupe le flux, comme en WS.
				fermer("message protocole invalide", nil)
				return
			}
			clair = reponse
		}
		resp, err := noiseSend.EncryptWithAd(nil, clair)
		if err != nil {
			fermer("chiffrement réponse", err)
			return
		}
		if err := frameWrite(flux, resp); err != nil {
			fermer("envoi réponse", err)
			return
		}
	}
}

// annuaire de bundles propre au listener QUIC (en mémoire, borné, comme
// celui du WebSocket : deux transports, deux registres indépendants).
var bundlesQuic = NewBundleRegistry(DefaultBundleLimit)

// frameRead lit une trame [len u32 BE][charge], bornée par frameMaxQuic.
func frameRead(stream io.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(stream, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > frameMaxQuic {
		return nil, errors.New("relay quic : trame trop grande")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(stream, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// frameWrite écrit une trame [len u32 BE][charge] en un seul write.
func frameWrite(stream io.Writer, data []byte) error {
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(data)))
	copy(buf[4:], data)
	_, err := stream.Write(buf)
	return err
}

// certificatAutoSigne : ECDSA P-256 auto-signé 10 ans. Son contenu est
// sans intérêt pour la confidentialité (le canal Noise fait le travail),
// il ne sert qu'au handshake TLS 1.3 du QUIC.
func certificatAutoSigne() (tls.Certificate, error) {
	cle, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	numero, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	gabarit := &x509.Certificate{
		SerialNumber:          numero,
		Subject:               pkix.Name{CommonName: "dring-relais"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"dring"},
	}
	der, err := x509.CreateCertificate(rand.Reader, gabarit, gabarit, &cle.PublicKey, cle)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: cle}, nil
}
