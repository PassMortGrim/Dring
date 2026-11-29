// Relais store-and-forward, miroir de core/src/sync/forwarder.rs.
package relay

import (
	"sort"
	"sync"
)

// Forwarder range les enveloppes par destinataire et les remet dès qu'il se
// présente (reconnexion, retour en zone mesh). Thread-safe : plusieurs
// connexions WebSocket peuvent déposer et récupérer en parallèle.
type Forwarder struct {
	mu              sync.Mutex
	boxes           map[[IdentityLen]byte]map[uint64]Envelope
	maxPerRecipient int
}

// NewForwarder crée un relais ; maxPerRecipient protège contre le
// remplissage abusif d'une boîte (quota par destinataire).
func NewForwarder(maxPerRecipient int) *Forwarder {
	return &Forwarder{
		boxes:           make(map[[IdentityLen]byte]map[uint64]Envelope),
		maxPerRecipient: maxPerRecipient,
	}
}

// Accept range une enveloppe pour son destinataire (dédupliquée par
// identifiant). Renvoie false si le quota du destinataire est saturé.
func (f *Forwarder) Accept(e Envelope) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	box, ok := f.boxes[e.Recipient]
	if !ok {
		box = make(map[uint64]Envelope)
		f.boxes[e.Recipient] = box
	}
	if _, known := box[e.ID]; known {
		return true // idempotent : déjà connu
	}
	if len(box) >= f.maxPerRecipient {
		return false
	}
	box[e.ID] = e
	return true
}

// Flush remet toutes les enveloppes d'un destinataire revenu en ligne, de la
// plus ancienne à la plus récente, et vide sa boîte.
func (f *Forwarder) Flush(recipient [IdentityLen]byte) []Envelope {
	f.mu.Lock()
	defer f.mu.Unlock()
	box, ok := f.boxes[recipient]
	if !ok {
		return nil
	}
	delete(f.boxes, recipient)
	envelopes := make([]Envelope, 0, len(box))
	for _, e := range box {
		envelopes = append(envelopes, e)
	}
	sort.Slice(envelopes, func(i, j int) bool {
		if envelopes[i].CreatedAt != envelopes[j].CreatedAt {
			return envelopes[i].CreatedAt < envelopes[j].CreatedAt
		}
		return envelopes[i].ID < envelopes[j].ID
	})
	return envelopes
}

// PurgeExpired supprime les enveloppes expirées et renvoie le nombre
// supprimé (purge RGPD : rien ne subsiste au-delà du TTL applicatif).
func (f *Forwarder) PurgeExpired(now uint64) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	removed := 0
	for recipient, box := range f.boxes {
		for id, e := range box {
			if e.Expired(now) {
				delete(box, id)
				removed++
			}
		}
		if len(box) == 0 {
			delete(f.boxes, recipient)
		}
	}
	return removed
}

// PendingFor compte les enveloppes en attente pour un destinataire.
func (f *Forwarder) PendingFor(recipient [IdentityLen]byte) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.boxes[recipient])
}
