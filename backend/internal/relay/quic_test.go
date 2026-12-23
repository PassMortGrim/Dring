package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/PassMortGrim/Dring/backend/internal/noise"
)

// loggerDiagnostic : tout sur stderr (niveau Debug) : les raisons de
// fermeture du flux QUIC côté serveur sont visibles dans le log CI.
func loggerDiagnostic() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// sessionQuic : client Noise complet sur un flux QUIC du relais, même
// séquence que le client web sur WebSocket (0x20, handshake, liaison
// d'identité avec pseudonyme éphémère).
type sessionQuic struct {
	stream quic.Stream
	send   *noise.CipherState
	recv   *noise.CipherState
}

func ouvrirSessionQuic(t *testing.T, relais *QUICRelay) *sessionQuic {
	t.Helper()
	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{ALPNQuic}}
	// Contexte du dial : Background, PAS un contexte annulé au retour de
	// la fonction (quic-go ferme la connexion à l'annulation du contexte
	// du dial : le defer coupait la connexion avant le Put du test).
	conn, err := quic.DialAddr(context.Background(), relais.Addr.String(), tlsConf, nil)
	if err != nil {
		t.Fatalf("dial QUIC : %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	stream, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("ouverture de flux : %v", err)
	}

	static := make([]byte, 32)
	if _, err := rand.Read(static); err != nil {
		t.Fatalf("clé statique : %v", err)
	}
	pubNoise, err := noise.PublicKeyFromPrivate(static)
	if err != nil {
		t.Fatalf("clé publique Noise : %v", err)
	}
	hs, err := noise.NewInitiatorWithStatic(static)
	if err != nil {
		t.Fatalf("initiateur : %v", err)
	}
	msg1, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatalf("msg1 : %v", err)
	}
	if err := frameWrite(stream, append([]byte{FrameNoise}, msg1...)); err != nil {
		t.Fatalf("envoi msg1 : %v", err)
	}
	reply, err := frameRead(stream)
	if err != nil {
		t.Fatalf("réponse handshake : %v", err)
	}
	if _, err := hs.ReadMessage(reply); err != nil {
		t.Fatalf("lecture msg2 : %v", err)
	}
	msg3, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatalf("msg3 : %v", err)
	}
	if err := frameWrite(stream, msg3); err != nil {
		t.Fatalf("envoi msg3 : %v", err)
	}
	send, recv := hs.Split()

	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("identité éphémère : %v", err)
	}
	liaison := append(append([]byte{}, pubEd...), ed25519.Sign(privEd, pubNoise)...)
	chiffre, err := send.EncryptWithAd(nil, liaison)
	if err != nil {
		t.Fatalf("chiffrement liaison : %v", err)
	}
	if err := frameWrite(stream, chiffre); err != nil {
		t.Fatalf("envoi liaison : %v", err)
	}
	return &sessionQuic{stream: stream, send: send, recv: recv}
}

func (s *sessionQuic) echange(t *testing.T, msg []byte) []byte {
	t.Helper()
	// Le message part CHIFFRÉ (le serveur ne reçoit que du Noise, comme
	// sur WebSocket : le mode clair y est réservé aux connexions sans
	// handshake, jamais en cours de session).
	chiffre, err := s.send.EncryptWithAd(nil, msg)
	if err != nil {
		t.Fatalf("chiffrement : %v", err)
	}
	if err := frameWrite(s.stream, chiffre); err != nil {
		t.Fatalf("envoi : %v", err)
	}
	resp, err := frameRead(s.stream)
	if err != nil {
		t.Fatalf("réponse : %v", err)
	}
	plain, err := s.recv.DecryptWithAd(nil, resp)
	if err != nil {
		t.Fatalf("déchiffrement : %v", err)
	}
	return plain
}

func TestQUICRelaisAllerRetour(t *testing.T) {
	relais, err := StartQUIC(loggerDiagnostic(), NewForwarder(QuotaParDefaut), nil, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("démarrage QUIC : %v", err)
	}
	defer relais.Close()
	s := ouvrirSessionQuic(t, relais)

	// Put d'une enveloppe pour le destinataire 7 : ack accepté.
	// (ExpiresAt au 1/1/2100 : handleFetch ne livre que le non-expiré.)
	ack := s.echange(t, putMessage(testEnvelope(1, 7, 0, 4102444800)))
	if len(ack) != 1 || ack[0] != 0x01 {
		t.Fatalf("ack inattendu : %x", ack)
	}

	// Fetch : l'enveloppe arrive, expéditeur scellé (sealed sender).
	livraison := s.echange(t, fetchMessage(identityOf(7)))
	if len(livraison) < 9 || livraison[0] != RelayDeliver {
		t.Fatalf("livraison inattendue : %x", livraison)
	}
	if count := binary.BigEndian.Uint32(livraison[1:5]); count != 1 {
		t.Fatalf("livraisons = %d, veut 1", count)
	}
	n := binary.BigEndian.Uint32(livraison[5:9])
	recue, err := DecodeEnvelope(livraison[9 : 9+n])
	if err != nil {
		t.Fatalf("décodage enveloppe : %v", err)
	}
	if recue.ID != 1 {
		t.Fatalf("id = %d, veut 1", recue.ID)
	}
	for i, b := range recue.Sender {
		if b != 0 {
			t.Fatalf("sender[%d] non scellé", i)
		}
	}
}

func TestQUICRefuseHorsNoise(t *testing.T) {
	relais, err := StartQUIC(loggerDiagnostic(), NewForwarder(QuotaParDefaut), nil, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("démarrage QUIC : %v", err)
	}
	defer relais.Close()

	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{ALPNQuic}}
	// Contexte du dial : Background, PAS un contexte annulé au retour de
	// la fonction (quic-go ferme la connexion à l'annulation du contexte
	// du dial : le defer coupait la connexion avant le Put du test).
	conn, err := quic.DialAddr(context.Background(), relais.Addr.String(), tlsConf, nil)
	if err != nil {
		t.Fatalf("dial QUIC : %v", err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("ouverture de flux : %v", err)
	}
	// Un premier message hors 0x20 ferme le flux : lecture en erreur.
	if err := frameWrite(stream, []byte{RelayPut, 0, 0, 0, 0}); err != nil {
		t.Fatalf("envoi : %v", err)
	}
	if err := stream.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("deadline : %v", err)
	}
	if _, err := frameRead(stream); err == nil {
		t.Fatal("flux resté ouvert sans handshake Noise")
	}
}

func TestQUICEmpreinteNonVide(t *testing.T) {
	relais, err := StartQUIC(loggerDiagnostic(), NewForwarder(QuotaParDefaut), nil, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("démarrage QUIC : %v", err)
	}
	defer relais.Close()
	var vide [32]byte
	if relais.Fingerprint == vide {
		t.Fatal("empreinte du certificat vide")
	}
}
