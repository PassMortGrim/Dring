// Fédération serveur-à-serveur via NATS (v1).
//
// Les relais d'une même fédération échangent les enveloppes des identités
// qu'ils hébergent : un client dépose toujours sur « son » relais, et
// l'enveloppe rejoint le relais d'accueil du destinataire. Le contenu
// reste opaque (E2EE Double Ratchet + sealed sender) : un relais ne sait
// jamais ce qu'il transporte, seulement pour quel identifiant.
//
// Principe :
//   - « qui relève ici habite ici » : à chaque RelayFetch (0x11), le
//     relais enregistre l'identité comme locale et l'annonce aux pairs
//     (au plus une fois par heure par identité, TTL de route 7 j) ;
//   - à un RelayPut (0x10) : si le destinataire est annoncé par un pair,
//     transfert ciblé sur le sujet dédié du pair ; sinon l'enveloppe est
//     rangée localement et, si le destinataire est inconnu, copiée aux
//     pairs (démarrage à froid) qui ne l'acceptent que s'ils hébergent le
//     destinataire ;
//   - une enveloppe ne traverse jamais deux relais : les copies livrées
//     ne sont jamais re-transférées (un saut max, pas de rebouclage).
//
// Limites v1 (voir docs/federation.md) : NATS cœur (at-most-once ; la
// copie locale reste en filet de sécurité), fédération de confiance (les
// pairs voient passer les enveloppes opaques en transit).
package relay

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	// Sujets NATS de la fédération.
	FedSubjectHome  = "dring.fed.home.v1"
	FedSubjectBcast = "dring.fed.env.bcast.v1"
	FedSubjectEnv   = "dring.fed.env." // + <relayID>

	// FedRouteTTL : durée de validité d'une annonce d'hébergement.
	FedRouteTTL = 7 * 24 * time.Hour
	// FedAnnounceMinInterval : re-publication d'une annonce au plus toutes
	// les heures par identité (protection contre le spam de Fetch).
	FedAnnounceMinInterval = time.Hour
	// FedMaxLocal : identités locales suivies au maximum (mémoire bornée).
	FedMaxLocal = 100000
)

// MessageBus est l'abstraction minimale du broker (NATS en production,
// faux bus synchrone dans les tests).
type MessageBus interface {
	Publish(subject string, data []byte) error
	// Subscribe abonne handler au sujet ; la fonction renvoyée désabonne.
	Subscribe(subject string, handler func(data []byte)) (unsub func(), err error)
}

// Federation gère les annonces d'hébergement et le transfert d'enveloppes
// vers les relais pairs.
type Federation struct {
	id  string
	bus MessageBus
	log *slog.Logger

	mu     sync.RWMutex
	routes map[[IdentityLen]byte]fedRoute // identité -> relais qui l'héberge
	local  map[[IdentityLen]byte]time.Time // identités qui relèvent ici

	// Câblé par NewFedStore : accepte une enveloppe d'un pair dans le
	// store local (le destinataire doit y être local).
	onDelivery func(Envelope) bool

	unsub []func()
}

// fedRoute : annonce d'hébergement apprise d'un pair.
type fedRoute struct {
	relayID   string
	expiresAt time.Time
}

// fedHome : annonce JSON « cette identité relève chez ce relais ».
type fedHome struct {
	RelayID   string `json:"relayId"`
	Identity  string `json:"identity"`
	ExpiresAt int64  `json:"expiresAt"`
}

// NewFederation crée la fédération ; Start l'abonne au broker.
func NewFederation(id string, bus MessageBus, log *slog.Logger) *Federation {
	return &Federation{
		id:     id,
		bus:    bus,
		log:    log,
		routes: make(map[[IdentityLen]byte]fedRoute),
		local:  make(map[[IdentityLen]byte]time.Time),
	}
}

// NewRelayID génère un identifiant de relais aléatoire (hex 16).
func NewRelayID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "dring-unknown"
	}
	return hex.EncodeToString(b[:])
}

// Start abonne la fédération aux annonces et aux enveloppes qui lui sont
// destinées.
func (f *Federation) Start() error {
	subs := []struct {
		subject string
		handler func([]byte)
	}{
		{FedSubjectHome, f.handleHome},
		{FedSubjectBcast, f.handleBroadcast},
		{FedSubjectEnv + f.id, f.handleEnvelope},
	}
	for _, s := range subs {
		unsub, err := f.bus.Subscribe(s.subject, s.handler)
		if err != nil {
			f.Stop()
			return err
		}
		f.unsub = append(f.unsub, unsub)
	}
	f.log.Info("fédération active", "relayId", f.id)
	return nil
}

// Stop désabonne la fédération du broker.
func (f *Federation) Stop() {
	for _, u := range f.unsub {
		u()
	}
	f.unsub = nil
}

// RelayID renvoie l'identifiant de ce relais dans la fédération.
func (f *Federation) RelayID() string { return f.id }

// MarkLocal enregistre que cette identité relève ici (Fetch local) et
// l'annonce aux pairs, au plus une fois par heure par identité.
func (f *Federation) MarkLocal(recipient [IdentityLen]byte) {
	f.mu.Lock()
	prev, connu := f.local[recipient]
	if connu && time.Since(prev) < FedAnnounceMinInterval {
		f.local[recipient] = time.Now()
		f.mu.Unlock()
		return // annonce déjà fraîche : pas de re-publication
	}
	if !connu && len(f.local) >= FedMaxLocal {
		f.evicterLocal()
	}
	f.local[recipient] = time.Now()
	f.mu.Unlock()

	annonce, err := json.Marshal(fedHome{
		RelayID:   f.id,
		Identity:  hex.EncodeToString(recipient[:]),
		ExpiresAt: time.Now().Add(FedRouteTTL).Unix(),
	})
	if err == nil {
		_ = f.bus.Publish(FedSubjectHome, annonce)
	}
}

// evicterLocal jette le dixième le plus ancien (plafond mémoire atteint).
func (f *Federation) evicterLocal() {
	type entree struct {
		k [IdentityLen]byte
		v time.Time
	}
	liste := make([]entree, 0, len(f.local))
	for k, v := range f.local {
		liste = append(liste, entree{k, v})
	}
	sort.Slice(liste, func(i, j int) bool { return liste[i].v.Before(liste[j].v) })
	quota := len(liste) / 10
	if quota < 1 {
		quota = 1
	}
	for i := 0; i < quota && i < len(liste); i++ {
		delete(f.local, liste[i].k)
	}
}

// IsLocal : true si cette identité a déjà relevé ici.
func (f *Federation) IsLocal(recipient [IdentityLen]byte) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, ok := f.local[recipient]
	return ok
}

// RouteFor renvoie le relais pair qui héberge ce destinataire ("" si
// l'identité est locale ou si aucune annonce fraîche n'est connue).
func (f *Federation) RouteFor(recipient [IdentityLen]byte) string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if _, ok := f.local[recipient]; ok {
		return ""
	}
	r, ok := f.routes[recipient]
	if !ok || time.Now().After(r.expiresAt) {
		return ""
	}
	if r.relayID == f.id {
		return ""
	}
	return r.relayID
}

// Forward envoie l'enveloppe au relais pair désigné.
func (f *Federation) Forward(relayID string, e Envelope) error {
	return f.bus.Publish(FedSubjectEnv+relayID, fedPayload(f.id, e.ToBytes()))
}

// Broadcast copie l'enveloppe à tous les pairs ; seuls ceux qui hébergent
// le destinataire l'accepteront.
func (f *Federation) Broadcast(e Envelope) {
	_ = f.bus.Publish(FedSubjectBcast, fedPayload(f.id, e.ToBytes()))
}

// sweepExpired purge routes et identités locales périmées (appelé depuis
// PurgeExpired, donc au rythme de la purge RGPD).
func (f *Federation) sweepExpired() {
	f.mu.Lock()
	defer f.mu.Unlock()
	maintenant := time.Now()
	for k, r := range f.routes {
		if maintenant.After(r.expiresAt) {
			delete(f.routes, k)
		}
	}
	for k, t := range f.local {
		if maintenant.Sub(t) > FedRouteTTL {
			delete(f.local, k)
		}
	}
}

// fedPayload : [relayId source][0x00][enveloppe binaire].
func fedPayload(id string, env []byte) []byte {
	out := make([]byte, 0, len(id)+1+len(env))
	out = append(out, id...)
	out = append(out, 0x00)
	return append(out, env...)
}

func splitPayload(p []byte) (src string, env []byte, ok bool) {
	i := bytes.IndexByte(p, 0x00)
	if i <= 0 || i == len(p)-1 {
		return "", nil, false
	}
	return string(p[:i]), p[i+1:], true
}

func (f *Federation) handleHome(data []byte) {
	var a fedHome
	if json.Unmarshal(data, &a) != nil || a.RelayID == "" || a.RelayID == f.id {
		return
	}
	id, err := hex.DecodeString(a.Identity)
	if err != nil || len(id) != IdentityLen {
		return
	}
	var recipient [IdentityLen]byte
	copy(recipient[:], id)
	expires := time.Unix(a.ExpiresAt, 0)
	if max := time.Now().Add(2 * FedRouteTTL); expires.After(max) {
		expires = max // borne la fenêtre annoncée
	}
	f.mu.Lock()
	f.routes[recipient] = fedRoute{relayID: a.RelayID, expiresAt: expires}
	f.mu.Unlock()
}

func (f *Federation) handleBroadcast(data []byte) {
	src, raw, ok := splitPayload(data)
	if !ok || src == f.id {
		return
	}
	f.deliver(raw)
}

func (f *Federation) handleEnvelope(data []byte) {
	_, raw, ok := splitPayload(data)
	if !ok {
		return
	}
	f.deliver(raw)
}

// deliver accepte une enveloppe d'un pair si et seulement si le
// destinataire relève ici ; jamais re-transférée (un saut max). Rien
// n'est journalisé sur les identités (protection des métadonnées).
func (f *Federation) deliver(raw []byte) {
	if f.onDelivery == nil {
		return
	}
	e, err := DecodeEnvelope(raw)
	if err != nil {
		return
	}
	if !f.IsLocal(e.Recipient) {
		return
	}
	f.onDelivery(e)
}

// ---- Intégration au store du relais --------------------------------------

// FedStore enveloppe un Store avec la fédération : les enveloppes dont le
// destinataire est hébergé par un pair sont transférées ; les autres sont
// rangées localement (et copiées aux pairs si le destinataire est inconnu,
// au cas où il relèverait chez l'un d'eux). Satisfait Store : le protocole
// du relais (0x10-0x12) ne change pas, les clients non plus.
type FedStore struct {
	inner Store
	fed   *Federation
}

var _ Store = (*FedStore)(nil)

// NewFedStore câble la fédération sur un store ; les enveloppes reçues
// des pairs sont acceptées dans inner si le destinataire y est local.
// fed peut être nil : simple passe-plat (relais autonome).
func NewFedStore(inner Store, fed *Federation) *FedStore {
	s := &FedStore{inner: inner, fed: fed}
	if fed != nil {
		fed.onDelivery = func(e Envelope) bool { return inner.Accept(e) }
	}
	return s
}

func (s *FedStore) Accept(e Envelope) bool {
	if s.fed == nil {
		return s.inner.Accept(e)
	}
	if dest := s.fed.RouteFor(e.Recipient); dest != "" {
		// Le destinataire relève chez un pair : transfert ciblé. La copie
		// locale ne serait jamais relevée ; on n'y consomme pas de quota.
		return s.fed.Forward(dest, e) == nil
	}
	accepted := s.inner.Accept(e)
	if !s.fed.IsLocal(e.Recipient) {
		// Destinataire inconnu : copie aux pairs (filet de sécurité du
		// démarrage à froid, avant la première annonce d'hébergement).
		s.fed.Broadcast(e)
	}
	return accepted
}

func (s *FedStore) Flush(recipient [IdentityLen]byte) []Envelope {
	if s.fed != nil {
		s.fed.MarkLocal(recipient)
	}
	return s.inner.Flush(recipient)
}

func (s *FedStore) PurgeExpired(now uint64) int {
	if s.fed != nil {
		s.fed.sweepExpired()
	}
	return s.inner.PurgeExpired(now)
}

func (s *FedStore) PendingFor(recipient [IdentityLen]byte) int {
	return s.inner.PendingFor(recipient)
}

// ---- Adaptateur NATS ------------------------------------------------------

// NatsBus adapte une connexion NATS à MessageBus.
type NatsBus struct {
	nc   *nats.Conn
	subs []*nats.Subscription
}

// NewNatsBus enveloppe une connexion NATS déjà établie.
func NewNatsBus(nc *nats.Conn) *NatsBus { return &NatsBus{nc: nc} }

func (b *NatsBus) Publish(subject string, data []byte) error {
	return b.nc.Publish(subject, data)
}

func (b *NatsBus) Subscribe(subject string, handler func(data []byte)) (func(), error) {
	sub, err := b.nc.Subscribe(subject, func(m *nats.Msg) { handler(m.Data) })
	if err != nil {
		return nil, err
	}
	b.subs = append(b.subs, sub)
	return func() { _ = sub.Unsubscribe() }, nil
}
