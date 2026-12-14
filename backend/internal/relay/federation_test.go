package relay

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// ---- faux bus : publication synchrone aux abonnés des autres bus -------
// (comme un réseau de relais ; déterministe, sans thread).

type fedTestSub struct {
	bus  *fedTestBus
	subj string
	fn   func([]byte)
}

type fedTestBus struct {
	hub  *fedTestHub
	mu   sync.Mutex
	subs map[*fedTestSub]bool
	sent map[string]int
}

type fedTestHub struct {
	mu   sync.Mutex
	subs map[*fedTestSub]bool
}

func newFedTestHub() *fedTestHub { return &fedTestHub{subs: map[*fedTestSub]bool{}} }

func (h *fedTestHub) newBus() *fedTestBus {
	return &fedTestBus{hub: h, subs: map[*fedTestSub]bool{}, sent: map[string]int{}}
}

func (b *fedTestBus) Publish(subject string, data []byte) error {
	b.mu.Lock()
	b.sent[subject]++
	b.mu.Unlock()
	b.hub.mu.Lock()
	var cibles []*fedTestSub
	for s := range b.hub.subs {
		if s.subj == subject && s.bus != b {
			cibles = append(cibles, s)
		}
	}
	b.hub.mu.Unlock()
	for _, s := range cibles {
		s.fn(append([]byte(nil), data...))
	}
	return nil
}

func (b *fedTestBus) Subscribe(subject string, handler func([]byte)) (func(), error) {
	s := &fedTestSub{bus: b, subj: subject, fn: handler}
	b.hub.mu.Lock()
	b.hub.subs[s] = true
	b.hub.mu.Unlock()
	b.mu.Lock()
	b.subs[s] = true
	b.mu.Unlock()
	return func() {
		b.hub.mu.Lock()
		delete(b.hub.subs, s)
		b.hub.mu.Unlock()
		b.mu.Lock()
		delete(b.subs, s)
		b.mu.Unlock()
	}, nil
}

func (b *fedTestBus) envoyes(subject string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent[subject]
}

var fedTestLog = slog.New(slog.NewTextHandler(io.Discard, nil))

func fedID(b byte) [IdentityLen]byte {
	var r [IdentityLen]byte
	r[0] = b
	return r
}

func fedEnv(id uint64, recipient [IdentityLen]byte) Envelope {
	return Envelope{
		ID:         id,
		Recipient:  recipient,
		Ciphertext: []byte("charge-opaque"),
		CreatedAt:  1,
		ExpiresAt:  1 << 40,
	}
}

// Un tiers dépose chez A pour une identité qui relève chez B : après
// l'annonce d'hébergement de B, l'enveloppe part en transfert ciblé.
func TestFederationTransfertCible(t *testing.T) {
	hub := newFedTestHub()
	a := NewFederation("relais-a", hub.newBus(), fedTestLog)
	b := NewFederation("relais-b", hub.newBus(), fedTestLog)
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Stop()
	defer b.Stop()

	innerA := NewForwarder(100)
	innerB := NewForwarder(100)
	storeA := NewFedStore(innerA, a)
	storeB := NewFedStore(innerB, b)

	x := fedID(0xAB)

	// X relève chez B : annonce apprise par A (bus synchrone).
	storeB.Flush(x)
	if got := a.RouteFor(x); got != "relais-b" {
		t.Fatalf("route attendue relais-b, obtenu %q", got)
	}

	busA := a.bus.(*fedTestBus)
	env := fedEnv(1, x)
	if !storeA.Accept(env) {
		t.Fatal("dépôt refusé")
	}
	if n := innerA.PendingFor(x); n != 0 {
		t.Fatalf("A ne doit pas garder de copie (transfert ciblé), %d en attente", n)
	}
	if n := innerB.PendingFor(x); n != 1 {
		t.Fatalf("B doit héberger l'enveloppe, %d en attente", n)
	}
	if busA.envoyes(FedSubjectBcast) != 0 {
		t.Fatal("aucune diffusion attendue quand la route est connue")
	}
	if n := storeB.Flush(x); len(n) != 1 || n[0].ID != 1 {
		t.Fatalf("livraison attendue chez B, %d enveloppe(s)", len(n))
	}
}

// A démarre après l'annonce de B (démarrage à froid) : le dépôt est rangé
// localement ET diffusé ; B, qui héberge l'identité, l'accepte.
func TestFederationDiffusionAFroid(t *testing.T) {
	hub := newFedTestHub()
	a := NewFederation("relais-a", hub.newBus(), fedTestLog)
	b := NewFederation("relais-b", hub.newBus(), fedTestLog)

	innerA := NewForwarder(100)
	innerB := NewForwarder(100)
	storeA := NewFedStore(innerA, a)
	storeB := NewFedStore(innerB, b)

	y := fedID(0x22)
	// B apprend Y avant que A ne s'abonne : A ratera l'annonce.
	storeB.Flush(y)
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Stop()
	defer b.Stop()

	if got := a.RouteFor(y); got != "" {
		t.Fatalf("A doit ignorer Y (annonce manquée), route=%q", got)
	}
	if !storeA.Accept(fedEnv(7, y)) {
		t.Fatal("dépôt refusé")
	}
	if n := innerB.PendingFor(y); n != 1 {
		t.Fatalf("B doit avoir reçu la diffusion, %d en attente", n)
	}
	// Copie locale conservée en filet de sécurité (NATS at-most-once).
	if n := innerA.PendingFor(y); n != 1 {
		t.Fatalf("A garde la copie locale à froid, %d en attente", n)
	}
}

// Une enveloppe ne traverse jamais deux relais : ni le transfert ciblé ni
// la diffusion ne sont re-émis par le relais qui livre.
func TestFederationPasDeRebouclage(t *testing.T) {
	hub := newFedTestHub()
	a := NewFederation("relais-a", hub.newBus(), fedTestLog)
	b := NewFederation("relais-b", hub.newBus(), fedTestLog)
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Stop()
	defer b.Stop()

	innerA := NewForwarder(100)
	innerB := NewForwarder(100)
	storeA := NewFedStore(innerA, a)
	storeB := NewFedStore(innerB, b)

	x := fedID(0x33)
	storeB.Flush(x) // annonce
	storeA.Accept(fedEnv(2, x))
	if busA := a.bus.(*fedTestBus); busA.envoyes(FedSubjectBcast) != 0 {
		t.Fatal("transfert ciblé : aucune diffusion attendue")
	}
	if busB := b.bus.(*fedTestBus); busB.envoyes(FedSubjectBcast) != 0 {
		t.Fatal("B ne doit jamais re-émettre l'enveloppe reçue")
	}

	// Cas diffusion : A diffuse une fois, B ne re-diffuse pas.
	z := fedID(0x44)
	storeA.Accept(fedEnv(3, z))
	if busA := a.bus.(*fedTestBus); busA.envoyes(FedSubjectBcast) != 1 {
		t.Fatalf("une seule diffusion attendue, %d", busA.envoyes(FedSubjectBcast))
	}
	if busB := b.bus.(*fedTestBus); busB.envoyes(FedSubjectBcast) != 0 {
		t.Fatal("B ne doit pas re-diffuser (un saut max)")
	}
}

// Une route périmée retombe sur le comportement local + diffusion.
func TestFederationRouteExpiree(t *testing.T) {
	hub := newFedTestHub()
	a := NewFederation("relais-a", hub.newBus(), fedTestLog)
	_ = a.Start()
	defer a.Stop()

	x := fedID(0x55)
	a.mu.Lock()
	a.routes[x] = fedRoute{relayID: "relais-b", expiresAt: time.Now().Add(-time.Minute)}
	a.mu.Unlock()
	if got := a.RouteFor(x); got != "" {
		t.Fatalf("route périmée doit être ignorée, obtenu %q", got)
	}
}

// Sans fédération, FedStore est une simple passe-plat.
func TestFedStoreSansFederation(t *testing.T) {
	inner := NewForwarder(10)
	s := NewFedStore(inner, nil)
	z := fedID(0x66)
	if !s.Accept(fedEnv(1, z)) {
		t.Fatal("dépôt refusé")
	}
	if n := inner.PendingFor(z); n != 1 {
		t.Fatalf("1 enveloppe attendue, %d", n)
	}
	if got := s.Flush(z); len(got) != 1 {
		t.Fatalf("1 livrée attendue, %d", len(got))
	}
}

// Un relais ignore ses propres annonces et ses propres diffusions.
func TestFederationIgnoreSesPropresMessages(t *testing.T) {
	hub := newFedTestHub()
	a := NewFederation("relais-a", hub.newBus(), fedTestLog)
	_ = a.Start()
	defer a.Stop()

	innerA := NewForwarder(100)
	_ = NewFedStore(innerA, a)

	x := fedID(0x77)
	annonce, err := json.Marshal(fedHome{
		RelayID:   "relais-a",
		Identity:  hex.EncodeToString(x[:]),
		ExpiresAt: time.Now().Add(FedRouteTTL).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	a.handleHome(annonce)
	a.mu.RLock()
	_, apprise := a.routes[x]
	a.mu.RUnlock()
	if apprise {
		t.Fatal("sa propre annonce ne doit pas créer de route")
	}

	// Sa propre diffusion n'est pas livrée non plus.
	a.MarkLocal(x)
	envSelf := fedEnv(9, x)
	a.handleBroadcast(fedPayload("relais-a", envSelf.ToBytes()))
	if n := innerA.PendingFor(x); n != 0 {
		t.Fatalf("sa propre diffusion doit être ignorée, %d en attente", n)
	}
}
