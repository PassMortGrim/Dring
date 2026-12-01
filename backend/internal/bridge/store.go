// Package bridge branche le pont Matrix au serveur Dring.
//
// Le pont n'est pas chiffré côté Matrix : les messages qu'il dépose
// ici sont en clair pour le serveur, contrairement aux enveloppes
// opaques du service de messages. C'est un point de confiance explicite
// (cf. docs/interop-matrix.md et docs/modele-menace.md) :
// l'authentification pont<->serveur est un secret partagé, la remise
// aux appareils passe par une boîte dédiée purgée au TTL applicatif
// (RGPD), et les enveloppes E2EE ne sont jamais touchées.
package bridge

import (
	"sort"
	"sync"
)

// InboxMessage est un message Matrix entrant, prêt à être remis aux
// appareils d'un utilisateur Dring.
type InboxMessage struct {
	EventID           string // déduplication (event_id Matrix)
	RecipientDeviceID string // appareil Dring destinataire
	Thread            string // salle/fil d'origine
	Sender            string // identité Dring ou MXID de secours
	Text              string
	Media             *InboxMedia // nil pour un message texte
	CreatedAt         int64       // epoch secondes
	ExpiresAt         int64       // epoch secondes (purge RGPD)
}

// InboxMedia porte un média entrant : octets bruts + métadonnées.
// La taille est bornée par matrix.MaxMediaBytes (8 Mio), vérifiée au
// dépôt ; en JSON les octets voyagent en base64, en JSONB côté
// PostgreSQL.
type InboxMedia struct {
	MimeType string `json:"mime"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Data     []byte `json:"data"`
}

// Store est l'interface commune de la boîte à messages du pont.
type Store interface {
	// Accept range un message (dédupliqué par (destinataire, event_id),
	// idempotent) ; false si le quota du destinataire est saturé.
	Accept(m InboxMessage, maxPerRecipient int) bool
	// Fetch remet les messages d'un appareil, triés, et les retire.
	Fetch(recipient string, limit int) ([]InboxMessage, error)
	// PurgeExpired supprime les expirés (RGPD) et renvoie leur nombre.
	PurgeExpired(now int64) int
	// PendingFor compte les messages en attente pour un appareil.
	PendingFor(recipient string) int
}

// MemoryStore : boîte en mémoire (tests et déploiements jetables).
type MemoryStore struct {
	mu    sync.Mutex
	boxes map[string]map[string]InboxMessage
}

// NewMemoryStore prépare une boîte vide.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{boxes: make(map[string]map[string]InboxMessage)}
}

// L'implémentation mémoire satisfait l'interface.
var _ Store = (*MemoryStore)(nil)

// Accept range le message ; idempotent (même event_id -> true sans
// doublon), false si le quota du destinataire est saturé.
func (s *MemoryStore) Accept(m InboxMessage, maxPerRecipient int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	box, ok := s.boxes[m.RecipientDeviceID]
	if !ok {
		box = make(map[string]InboxMessage)
		s.boxes[m.RecipientDeviceID] = box
	}
	if _, known := box[m.EventID]; known {
		return true
	}
	if len(box) >= maxPerRecipient {
		return false
	}
	box[m.EventID] = m
	return true
}

// Fetch remet les messages d'un appareil (du plus ancien au plus
// récent) et les retire : rien n'est livré deux fois.
func (s *MemoryStore) Fetch(recipient string, limit int) ([]InboxMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	box, ok := s.boxes[recipient]
	if !ok {
		return nil, nil
	}
	out := make([]InboxMessage, 0, len(box))
	for _, m := range box {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].EventID < out[j].EventID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	for _, m := range out {
		delete(box, m.EventID)
	}
	if len(box) == 0 {
		delete(s.boxes, recipient)
	}
	return out, nil
}

// PurgeExpired supprime les messages expirés et renvoie leur nombre.
func (s *MemoryStore) PurgeExpired(now int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for recipient, box := range s.boxes {
		for id, m := range box {
			if m.ExpiresAt <= now {
				delete(box, id)
				removed++
			}
		}
		if len(box) == 0 {
			delete(s.boxes, recipient)
		}
	}
	return removed
}

// PendingFor compte les messages en attente pour un appareil.
func (s *MemoryStore) PendingFor(recipient string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.boxes[recipient])
}
