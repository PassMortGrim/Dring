package noise

import (
	"bytes"
	"testing"
)

func fullHandshake(t *testing.T) (send, recv *CipherState, serverRemoteStatic []byte) {
	t.Helper()
	initiator, err := NewInitiator()
	if err != nil {
		t.Fatalf("initiateur : %v", err)
	}
	responder, err := NewResponder()
	if err != nil {
		t.Fatalf("répondeur : %v", err)
	}

	// -> e
	msg1, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatalf("msg1 : %v", err)
	}
	// <- e, ee, s, es
	msg2, err := responder.WriteMessage(nil)
	if err != nil {
		t.Fatalf("msg2 : %v", err)
	}
	// -> s, se
	msg3, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatalf("msg3 : %v", err)
	}

	clientSend, clientRecv := initiator.Split()
	if !initiator.Finished() {
		t.Fatal("handshake initiateur non terminé")
	}

	if _, err := responder.ReadMessage(msg1); err != nil {
		t.Fatalf("répondeur msg1 : %v", err)
	}
	if _, err := initiator.ReadMessage(msg2); err != nil {
		t.Fatalf("initiateur msg2 : %v", err)
	}
	if _, err := responder.ReadMessage(msg3); err != nil {
		t.Fatalf("répondeur msg3 : %v", err)
	}
	if !responder.Finished() {
		t.Fatal("handshake répondeur non terminé")
	}
	serverSend, serverRecv := responder.Split()

	_ = clientSend
	_ = clientRecv
	send, recv = serverSend, serverRecv
	return send, recv, responder.RemoteStatic()
}

func TestHandshakeAndTransport(t *testing.T) {
	initiator, err := NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewResponder()
	if err != nil {
		t.Fatal(err)
	}

	msg1, err := initiator.WriteMessage([]byte("salut"))
	if err != nil {
		t.Fatal(err)
	}
	msg2, err := responder.WriteMessage([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	msg3, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Les payloads passent dans les messages de handshake.
	p1, err := responder.ReadMessage(msg1)
	if err != nil || string(p1) != "salut" {
		t.Fatalf("payload msg1 : %q, %v", p1, err)
	}
	p2, err := initiator.ReadMessage(msg2)
	if err != nil || string(p2) != "hello" {
		t.Fatalf("payload msg2 : %q, %v", p2, err)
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

func TestTamperedCiphertextRejected(t *testing.T) {
	_, _, _ = fullHandshake(t)
	initiator, _ := NewInitiator()
	responder, _ := NewResponder()
	msg1, _ := initiator.WriteMessage(nil)
	_, _ = responder.ReadMessage(msg1)
	msg2, _ := responder.WriteMessage(nil)
	_, _ = initiator.ReadMessage(msg2)
	msg3, _ := initiator.WriteMessage(nil)
	_, _ = responder.ReadMessage(msg3)
	iSend, rRecv := initiator.Split(), responder.Split()[0]
	sendState, recvState := iSend, rRecv

	ct, _ := sendState.EncryptWithAd(nil, []byte("secret"))
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := recvState.DecryptWithAd(nil, tampered); err == nil {
		t.Fatal("ciphertext altéré accepté")
	}
}

func TestWrongKeysFail(t *testing.T) {
	a, _ := NewInitiator()
	b, _ := NewResponder()
	m1, _ := a.WriteMessage(nil)
	if _, err := b.ReadMessage(m1); err != nil {
		t.Fatal(err)
	}
	m2, _ := b.WriteMessage(nil)
	if _, err := a.ReadMessage(m2); err != nil {
		t.Fatal(err)
	}
	m3, _ := a.WriteMessage(nil)
	if _, err := b.ReadMessage(m3); err != nil {
		t.Fatal(err)
	}
	iSend, bRecv := a.Split(), b.Split()[0]

	// Un tiers qui n'a pas participé au handshake ne peut rien déchiffrer.
	ev, _ := NewResponder()
	evSend, _ := ev.Split()
	ct, _ := evSend.EncryptWithAd(nil, []byte("eve"))
	if _, err := bRecv.DecryptWithAd(nil, ct); err == nil {
		t.Fatal("ciphertext d'un tiers accepté")
	}
	_ = iSend
	// Vérification croisée : le pair légitime déchiffre bien.
	ct2, _ := iSend.EncryptWithAd(nil, []byte("ok"))
	if _, err := bRecv.DecryptWithAd(nil, ct2); err != nil {
		t.Fatalf("pair légitime refusé : %v", err)
	}
}

func TestProtocolNameIs32Bytes(t *testing.T) {
	if len(ProtocolName) != 32 {
		t.Fatalf("nom de protocole = %d octets, veut 32", len(ProtocolName))
	}
	// h initial = nom du protocole tel quel (exigence de la spécification).
	ss := initializeSymmetric([]byte(ProtocolName))
	if !bytes.Equal(ss.h[:], []byte(ProtocolName)) {
		t.Fatal("h initial incorrect")
	}
}
