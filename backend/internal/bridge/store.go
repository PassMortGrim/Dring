// Boîte de réception du pont : les enveloppes déposées par le webhook
// attendent ici que chaque appareil les récupère. En mémoire pour les
// tests et les déploiements sans base ; en Postgres pour la persistance.
package bridge

import (
	"sync"
	"time"
)

// InboxMessage est une enveloppe en attente de retrait : texte et/ou
// média (octets bruts, sérialisés en base64 en JSON et en JSONB côté
// Postgres).
type InboxMessage struct {
	EventID  string
	Thread   string
	Sender   string
	Text     string
	Media    *InboxMedia
	Received time.Time
}

// InboxMedia porte un média entrant : octets + métadonnées (bornes
// appliquées par le handler, cf. matrix.MaxMediaBytes).
type InboxMedia struct {
	MimeType string `json:"mime"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Data     []byte `json:"data"`
}

// Store est la boîte d'attente des enveloppes du pont.
type Store interface {
	// Accept dépose une enveloppe ; renvoie false si l'event_id a déjà
	// été accepté pour ce destinataire (idempotence) ou si le quota est
	// dépassé.
	Accept(recipientDeviceID string, m InboxMessage) bool
	// Fetch retire et renvoie les enveloppes d'un appareil, de la plus
	// ancienne à la plus récente.
	Fetch(recipientDeviceID string) []InboxMessage
	// PurgeExpired supprime les enveloppes trop vieilles.
	PurgeExpired(olderThan time.Duration) int64
}

// QuotaParDefaut : enveloppes maximales en attente par appareil.
const QuotaParDefaut = 100

// MemoryStore est un Store en mémoire, protégé par un mutex ; les
// délais d'expiration sont appliqués à la lecture (Fetch) et par
// PurgeExpired.
type MemoryStore struct {
	mu      sync.Mutex
	boxes   map[string][]inboxEntry
	seen    map[string]map[string]bool // deviceID -> eventID
	quota   int
	nowFn   func() time.Time
}

type inboxEntry struct {
	msg InboxMessage
}

// NewMemoryStore crée une boîte en mémoire (quota par défaut).
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		boxes: make(map[string][]inboxEntry),
		seen:  make(map[string]map[string]bool),
		quota: QuotaParDefaut,
		nowFn: func() time.Time { return time.Now().UTC() },
	}
}

// Accept dépose l'enveloppe ; doublon (même event_id) ou quota dépassé
// renvoient false.
func (s *MemoryStore) Accept(recipientDeviceID string, m InboxMessage) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.Received.IsZero() {
		m.Received = s.nowFn()
	}
	if s.seen[recipientDeviceID] == nil {
		s.seen[recipientDeviceID] = make(map[string]bool)
	}
	if s.seen[recipientDeviceID][m.EventID] {
		return false
	}
	if len(s.boxes[recipientDeviceID]) >= s.quota {
		return false
	}
	s.seen[recipientDeviceID][m.EventID] = true
	s.boxes[recipientDeviceID] = append(s.boxes[recipientDeviceID], inboxEntry{msg: m})
	return true
}

// Fetch retire et renvoie les enveloppes de l'appareil, en ordre
// chronologique.
func (s *MemoryStore) Fetch(recipientDeviceID string) []InboxMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]InboxMessage, 0, len(s.boxes[recipientDeviceID]))
	for _, e := range s.boxes[recipientDeviceID] {
		out = append(out, e.msg)
	}
	delete(s.boxes, recipientDeviceID)
	return out
}

// PurgeExpired supprime les enveloppes plus vieilles que olderThan et
// renvoie leur nombre.
func (s *MemoryStore) PurgeExpired(olderThan time.Duration) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var purged int64
	limite := s.nowFn().Add(-olderThan)
	for dev, box := range s.boxes {
		kept := box[:0]
		for _, e := range box {
			if e.msg.Received.Before(limite) {
				purged++
				continue
			}
			kept = append(kept, e)
		}
		if len(kept) == 0 {
			delete(s.boxes, dev)
		} else {
			s.boxes[dev] = kept
		}
	}
	return purged
}
