package noise

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestHandshakeAndTransport(t *testing.T) {
	initiator, err := NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewResponder()
	if err != nil {
		t.Fatal(err)
	}

	// Ordre XX : chaque message écrit doit être lu avant le suivant.
	msg1, err := initiator.WriteMessage([]byte("salut"))
	if err != nil {
		t.Fatal(err)
	}
	p1, err := responder.ReadMessage(msg1)
	if err != nil || string(p1) != "salut" {
		t.Fatalf("payload msg1 : %q, %v", p1, err)
	}
	msg2, err := responder.WriteMessage([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := initiator.ReadMessage(msg2)
	if err != nil || string(p2) != "hello" {
		t.Fatalf("payload msg2 : %q, %v", p2, err)
	}
	msg3, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.ReadMessage(msg3); err != nil {
		t.Fatal(err)
	}

	// Transport : chaque côté émet avec son propre CipherState.
	iSend, iRecv := initiator.Split()
	rSend, rRecv := responder.Split()

	ct, err := iSend.EncryptWithAd(nil, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := rRecv.DecryptWithAd(nil, ct)
	if err != nil || string(pt) != "ping" {
		t.Fatalf("ping : %q, %v", pt, err)
	}
	ct2, err := rSend.EncryptWithAd(nil, []byte("pong"))
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := iRecv.DecryptWithAd(nil, ct2)
	if err != nil || string(pt2) != "pong" {
		t.Fatalf("pong : %q, %v", pt2, err)
	}
}

func handshakePair(t *testing.T) (*CipherState, *CipherState) {
	t.Helper()
	initiator, err := NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewResponder()
	if err != nil {
		t.Fatal(err)
	}
	msg1, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.ReadMessage(msg1); err != nil {
		t.Fatal(err)
	}
	msg2, err := responder.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := initiator.ReadMessage(msg2); err != nil {
		t.Fatal(err)
	}
	msg3, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.ReadMessage(msg3); err != nil {
		t.Fatal(err)
	}
	iSend, _ := initiator.Split()
	_, rRecv := responder.Split()
	return iSend, rRecv
}

func TestTamperedCiphertextRejected(t *testing.T) {
	sendState, recvState := handshakePair(t)

	ct, err := sendState.EncryptWithAd(nil, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := recvState.DecryptWithAd(nil, tampered); err == nil {
		t.Fatal("ciphertext altéré accepté")
	}
}

func TestWrongKeysFail(t *testing.T) {
	sendState, recvState := handshakePair(t)

	// Un tiers qui n'a pas participé au handshake ne peut rien déchiffrer.
	eve, err := NewResponder()
	if err != nil {
		t.Fatal(err)
	}
	eveSend, _ := eve.Split()
	ct, err := eveSend.EncryptWithAd(nil, []byte("eve"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recvState.DecryptWithAd(nil, ct); err == nil {
		t.Fatal("ciphertext d'un tiers accepté")
	}

	// Vérification croisée : le pair légitime déchiffre bien.
	ct2, err := sendState.EncryptWithAd(nil, []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recvState.DecryptWithAd(nil, ct2); err != nil {
		t.Fatalf("pair légitime refusé : %v", err)
	}
}

func TestProtocolNameIs32Bytes(t *testing.T) {
	if len(ProtocolName) != 32 {
		t.Fatalf("nom de protocole = %d octets, veut 32", len(ProtocolName))
	}
	// h initial = nom du protocole, puis MixHash(prologue vide) : après
	// initialisation, h = SHA256(nom) (spécification Noise, rév. 34).
	ss := initializeSymmetric([]byte(ProtocolName))
	want := sha256.Sum256([]byte(ProtocolName))
	if !bytes.Equal(ss.h[:], want[:]) {
		t.Fatal("h initial incorrect")
	}
}
