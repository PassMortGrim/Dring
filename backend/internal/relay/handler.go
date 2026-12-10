// Transport WebSocket du relais : une connexion, des messages binaires.
//
// Deux modes de connexion :
//   - clair (historique) : messages du protocole 0x10-0x12 directs ;
//   - Noise : premier message [0x20][msg1], puis trames de handshake nues,
//     puis trames chiffrées dont la première charge déchiffrée est la
//     liaison d'identité (pub Ed25519 || signature de la clé Noise statique
//     du client, cf. core/src/noise_session.rs). Le relais vérifie la
//     signature : un MITM est détecté, et l'identité présentée est un
//     pseudonyme éphémère (le client en génère une par connexion, pour ne
//     rien lier à son identité réelle : sealed sender préservé).
package relay

import (
	"crypto/ed25519"
	"encoding/hex"
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"

	"github.com/PassMortGrim/Dring/backend/internal/noise"
)

// QuotaParDefaut : enveloppes en attente max par destinataire (parité avec
// le Forwarder::new(100) des tests Rust).
const QuotaParDefaut = 100

// FrameNoise marque une connexion chiffrée Noise (premier message).
const FrameNoise = 0x20

// identityMsgLen : pub Ed25519 (32) || signature de la clé Noise (64).
const identityMsgLen = 96

// Register branche le relais sur /ws/relay et démarre la purge périodique
// des enveloppes expirées (TTL applicatif / RGPD). Le store (mémoire ou
// PostgreSQL) est injecté par le serveur selon la configuration.
func Register(app *fiber.App, log *slog.Logger, store Store, noiseStatic []byte) {
	// Clé statique Noise du relais : persistée si DRING_RELAY_NOISE_SECRET
	// est défini (épinglage client possible), sinon éphémère par démarrage.
	var noiseStaticPriv []byte
	var noisePublicKey []byte
	if len(noiseStatic) == 32 {
		noiseStaticPriv = noiseStatic
		if pk, err := noise.PublicKeyFromPrivate(noiseStatic); err == nil {
			noisePublicKey = pk
		}
		log.Info("relais : clé Noise statique chargée (épinglage client disponible)")
	} else {
		log.Warn("relais : clé Noise éphémère (définissez DRING_RELAY_NOISE_SECRET pour l'épinglage)")
	}

	// Clé publique du relais, à épingler côté client (anti-MITM persistant).
	app.Get("/ws/relay/pubkey", func(c *fiber.Ctx) error {
		if noisePublicKey == nil {
			return c.JSON(fiber.Map{"publicKey": ""})
		}
		return c.JSON(fiber.Map{"publicKey": hex.EncodeToString(noisePublicKey)})
	})

	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			if n := store.PurgeExpired(uint64(time.Now().Unix())); n > 0 {
				log.Debug("purge relais", "expirees", n)
			}
		}
	}()

	// Annuaire public de bundles : dépôt (0x13) et lecture (0x14),
	// l'échange de contacts sans copier-coller. En mémoire, borné.
	bundles := NewBundleRegistry(DefaultBundleLimit)

	app.Get("/ws/relay", websocket.New(func(c *websocket.Conn) {
		// 0x20 Noise : handshake (jusqu'à ~200 o) ; 0x10 Put : 1+4+enveloppe.
		c.SetReadLimit(5 + MaxEnvelopeSize + 1024)
		var (
			handshake       *noise.HandshakeState
			noiseSend       *noise.CipherState
			noiseRecv       *noise.CipherState
			noiseDone       bool
			identityChecked bool
			first           = true
		)
		for {
			msgType, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if msgType != websocket.BinaryMessage {
				continue // texte : ignoré, la connexion reste ouverte
			}

			if first {
				first = false
				if len(msg) > 0 && msg[0] == FrameNoise {
					if noiseStaticPriv != nil {
						handshake, err = noise.NewResponderWithStatic(noiseStaticPriv)
					} else {
						handshake, err = noise.NewResponder()
					}
					if err != nil {
						return
					}
					// -> e : consommer msg1, répondre <- e, ee, s, es.
					if _, err := handshake.ReadMessage(msg[1:]); err != nil {
						return
					}
					reply, err := handshake.WriteMessage(nil)
					if err != nil {
						return
					}
					if err := c.WriteMessage(websocket.BinaryMessage, reply); err != nil {
						return
					}
					continue
				}
				// Sinon : mode clair historique, traité plus bas.
			}

			if handshake != nil && !noiseDone {
				// -> s, se : dernier message du handshake.
				if _, err := handshake.ReadMessage(msg); err != nil {
					return
				}
				noiseSend, noiseRecv = handshake.Split()
				noiseDone = true
				continue
			}

			if handshake != nil && !identityChecked {
				plain, err := noiseRecv.DecryptWithAd(nil, msg)
				if err != nil {
					return
				}
				if len(plain) != identityMsgLen {
					return
				}
				var signature [ed25519.SignatureSize]byte
				copy(signature[:], plain[32:])
				// La signature porte sur la clé Noise statique du client.
				if !ed25519.Verify(ed25519.PublicKey(plain[:32]), handshake.RemoteStatic(), signature[:]) {
					return // liaison invalide : MITM ou falsification
				}
				identityChecked = true
				continue
			}

			var plaintext []byte
			if noiseDone {
				plaintext, err = noiseRecv.DecryptWithAd(nil, msg)
				if err != nil {
					return
				}
			} else {
				plaintext = msg
			}

			// Annuaire de bundles : disponible en clair comme sous
			// Noise, traité avant le protocole d'enveloppes.
			if len(plaintext) > 0 && (plaintext[0] == FrameBundlePut || plaintext[0] == FrameBundleGet) {
				bresp, bok := HandleBundle(bundles, plaintext)
				if !bok {
					return
				}
				bout := bresp
				if noiseDone {
					bout, err = noiseSend.EncryptWithAd(nil, bresp)
					if err != nil {
						return
					}
				}
				if err := c.WriteMessage(websocket.BinaryMessage, bout); err != nil {
					return
				}
				continue
			}

			resp, ok := HandleMessage(store, plaintext, uint64(time.Now().Unix()))
			if !ok {
				// Message invalide : le relais Rust coupe aussi la connexion.
				return
			}
			out := resp
			if noiseDone {
				out, err = noiseSend.EncryptWithAd(nil, resp)
				if err != nil {
					return
				}
			}
			if err := c.WriteMessage(websocket.BinaryMessage, out); err != nil {
				return
			}
		}
	}))
}
