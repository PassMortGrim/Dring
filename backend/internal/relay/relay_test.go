package relay

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func testEnvelope(id uint64, recipient byte, created, expires uint64) Envelope {
	var e Envelope
	e.ID = id
	for i := range e.Recipient {
		e.Recipient[i] = recipient
	}
	for i := range e.Sender {
		e.Sender[i] = 9
	}
	e.Ciphertext = []byte{1, 2, 3, 4, 5, 6, 7, 8}
	e.CreatedAt = created
	e.ExpiresAt = expires
	return e
}

func TestEnvelopeRoundTrip(t *testing.T) {
	e := testEnvelope(42, 1, 1000, 2000)
	b := e.ToBytes()
	if len(b) != EnvelopeHeaderLen+len(e.Ciphertext) {
		t.Fatalf("taille inattendue : %d", len(b))
	}
	got, err := DecodeEnvelope(b)
	if err != nil {
		t.Fatalf("décodage : %v", err)
	}
	if got.ID != e.ID || got.Recipient != e.Recipient || got.Sender != e.Sender ||
		got.CreatedAt != e.CreatedAt || got.ExpiresAt != e.ExpiresAt ||
		!bytes.Equal(got.Ciphertext, e.Ciphertext) {
		t.Fatal("aller-retour binaire non fidèle")
	}
	// Troncature ou octet parasite : rejeté.
	if _, err := DecodeEnvelope(b[:len(b)-1]); err == nil {
		t.Fatal("troncature acceptée")
	}
	if _, err := DecodeEnvelope(append(b, 0)); err == nil {
		t.Fatal("octet parasite accepté")
	}
}

func TestSealedSender(t *testing.T) {
	e := testEnvelope(1, 1, 0, 100)
	e.SealSender()
	for i, b := range e.Sender {
		if b != 0 {
			t.Fatalf("sender[%d] non scellé", i)
		}
	}
	if !e.Expired(100) || e.Expired(99) {
		t.Fatal("expiration incorrecte")
	}
}

func TestForwarderStoreForwardDedup(t *testing.T) {
	fwd := NewForwarder(10)
	if !fwd.Accept(testEnvelope(1, 1, 10, 1000)) {
		t.Fatal("enveloppe 1 refusée")
	}
	if !fwd.Accept(testEnvelope(2, 1, 20, 1000)) {
		t.Fatal("enveloppe 2 refusée")
	}
	if !fwd.Accept(testEnvelope(3, 2, 5, 1000)) {
		t.Fatal("enveloppe 3 refusée")
	}
	// Doublon idempotent.
	if !fwd.Accept(testEnvelope(1, 1, 10, 1000)) {
		t.Fatal("doublon refusé (attendu : idempotent)")
	}
	if got := fwd.PendingFor(identityOf(1)); got != 2 {
		t.Fatalf("en attente = %d, veut 2", got)
	}
	delivered := fwd.Flush(identityOf(1))
	if len(delivered) != 2 || delivered[0].ID != 1 || delivered[1].ID != 2 {
		t.Fatal("livraison non triée ou incomplète")
	}
	if fwd.PendingFor(identityOf(1)) != 0 || len(fwd.Flush(identityOf(1))) != 0 {
		t.Fatal("boîte non vidée")
	}
}

func TestForwarderQuotaAndPurge(t *testing.T) {
	fwd := NewForwarder(2)
	if !fwd.Accept(testEnvelope(1, 1, 0, 100)) || !fwd.Accept(testEnvelope(2, 1, 0, 100)) {
		t.Fatal("remplissage initial refusé")
	}
	if fwd.Accept(testEnvelope(3, 1, 0, 100)) {
		t.Fatal("quota non appliqué")
	}
	if got := fwd.PurgeExpired(100); got != 2 {
		t.Fatalf("purge = %d, veut 2", got)
	}
	if fwd.PendingFor(identityOf(1)) != 0 {
		t.Fatal("boîte non purgée")
	}
}

func identityOf(b byte) [IdentityLen]byte {
	var id [IdentityLen]byte
	for i := range id {
		id[i] = b
	}
	return id
}

func putMessage(e Envelope) []byte {
	body := e.ToBytes()
	msg := make([]byte, 5+len(body))
	msg[0] = RelayPut
	binary.BigEndian.PutUint32(msg[1:5], uint32(len(body)))
	copy(msg[5:], body)
	return msg
}

func fetchMessage(recipient [IdentityLen]byte) []byte {
	msg := make([]byte, 1+IdentityLen)
	msg[0] = RelayFetch
	copy(msg[1:], recipient[:])
	return msg
}

func TestHandleMessagePutAck(t *testing.T) {
	fwd := NewForwarder(10)
	resp, ok := HandleMessage(fwd, putMessage(testEnvelope(7, 1, 0, 1000)), 0)
	if !ok || !bytes.Equal(resp, ackAccepted) {
		t.Fatalf("ack = %v, %v", resp, ok)
	}
	// Quota saturé : refus propre.
	small := NewForwarder(0)
	resp, ok = HandleMessage(small, putMessage(testEnvelope(8, 1, 0, 1000)), 0)
	if !ok || !bytes.Equal(resp, ackRefused) {
		t.Fatalf("quota non signalé : %v, %v", resp, ok)
	}
}

func TestHandleMessageFetchDeliversSealed(t *testing.T) {
	fwd := NewForwarder(10)
	if _, ok := HandleMessage(fwd, putMessage(testEnvelope(1, 1, 0, 1000)), 0); !ok {
		t.Fatal("put refusé")
	}
	recipient := identityOf(1)
	resp, ok := HandleMessage(fwd, fetchMessage(recipient), 500)
	if !ok {
		t.Fatal("fetch invalide")
	}
	if resp[0] != RelayDeliver {
		t.Fatalf("type de réponse = %#x", resp[0])
	}
	if got := binary.BigEndian.Uint32(resp[1:5]); got != 1 {
		t.Fatalf("count = %d, veut 1", got)
	}
	n := int(binary.BigEndian.Uint32(resp[5:9]))
	env, err := DecodeEnvelope(resp[9 : 9+n])
	if err != nil {
		t.Fatalf("enveloppe livrée invalide : %v", err)
	}
	if env.Recipient != recipient {
		t.Fatal("destinataire altéré")
	}
	// Sealed sender : le relais ne doit voir aucun expéditeur.
	for i, b := range env.Sender {
		if b != 0 {
			t.Fatalf("sender[%d] visible du relais", i)
		}
	}
	// La boîte est vidée après livraison.
	if fwd.PendingFor(recipient) != 0 {
		t.Fatal("boîte non vidée après fetch")
	}
}

func TestHandleMessageRejectsMalformed(t *testing.T) {
	fwd := NewForwarder(10)
	cases := [][]byte{
		{},
		{0x99},                          // type inconnu
		{RelayPut, 0, 0, 0},             // tronqué
		{RelayFetch, 1, 2, 3},           // fetch trop court
		{RelayPut, 0, 0, 0, 4, 1, 2, 3}, // longueur annoncée != réelle
	}
	for i, msg := range cases {
		if resp, ok := HandleMessage(fwd, msg, 0); ok {
			t.Fatalf("cas %d accepté à tort (resp=%v)", i, resp)
		}
	}
}
