// Bridge v0 : salle Matrix <-> flux de messages Dring. Le pont reçoit
// les événements /sync (dédup en mémoire par event_id, échos ignorés)
// et fait partir les messages Dring (texte et médias) vers la salle du
// fil.
package matrix

import (
	"context"
	"fmt"
	"sync"
)

// Fenêtre de dédup en mémoire (v0 sans état persistant).
const maxSeenEvents = 8192

// Bridge relie un client Matrix à un récepteur Dring.
type Bridge struct {
	client      *Client
	self        string
	defaultRoom string
	inbound     func(Message)

	mu   sync.Mutex
	seen map[string]struct{}
}

// NewBridge prépare le pont ; self = MXID du bot (échos filtrés),
// defaultRoom = salle de repli des envois sans fil, inbound =
// récepteur des messages Matrix venant des autres (texte ou média :
// le média y arrive avec ses métadonnées, sans octets, à télécharger
// via DownloadMedia).
func NewBridge(client *Client, self, defaultRoom string, inbound func(Message)) *Bridge {
	return &Bridge{
		client:      client,
		self:        self,
		defaultRoom: defaultRoom,
		inbound:     inbound,
		seen:        make(map[string]struct{}, 64),
	}
}

// Run boucle /sync jusqu'à l'annulation du contexte ou la première
// erreur transport ; renvoie la position atteinte (à reprendre tel quel
// pour ne rien reperdre, les event_id déjà vus restant dédupliqués).
func (b *Bridge) Run(ctx context.Context, since string, timeoutMS int) (string, error) {
	for {
		select {
		case <-ctx.Done():
			return since, ctx.Err()
		default:
		}
		out, err := b.client.Sync(ctx, since, timeoutMS)
		if err != nil {
			return since, err
		}
		since = out.NextBatch
		for roomID, room := range out.Rooms {
			for _, ev := range room.Timeline.Events {
				b.deliver(roomID, ev)
			}
		}
	}
}

// deliver traite un événement : dédup event_id, filtrage, puis remise
// au récepteur Dring.
func (b *Bridge) deliver(roomID string, ev Event) {
	if ev.EventID == "" {
		return
	}
	b.mu.Lock()
	if _, dup := b.seen[ev.EventID]; dup {
		b.mu.Unlock()
		return
	}
	if len(b.seen) >= maxSeenEvents {
		b.seen = make(map[string]struct{}, 64)
	}
	b.seen[ev.EventID] = struct{}{}
	b.mu.Unlock()

	msg, ok := FromEvent(roomID, ev, b.self)
	if !ok || b.inbound == nil {
		return
	}
	b.inbound(msg)
}

// Forward fait partir un message texte Dring vers sa salle Matrix (le
// fil, à défaut la salle par défaut).
func (b *Bridge) Forward(ctx context.Context, m Message) (string, error) {
	room := m.Thread
	if room == "" {
		room = b.defaultRoom
	}
	if room == "" {
		return "", fmt.Errorf("matrix: salle de destination inconnue")
	}
	return b.client.SendText(ctx, room, m.Text, DringContent(m))
}

// ForwardMedia fait partir un média Dring vers sa salle Matrix :
// téléversement du contenu (mxc://) puis événement
// m.image/m.audio/m.video/m.file avec le contenu Dring (fil, auteur,
// légende). Les octets ne sont PAS chiffrés côté Matrix : côté client
// Dring, le média repart chiffré vers les contacts via le chunking
// E2EE du moteur.
func (b *Bridge) ForwardMedia(ctx context.Context, m Message, data []byte) (string, error) {
	room := m.Thread
	if room == "" {
		room = b.defaultRoom
	}
	if room == "" {
		return "", fmt.Errorf("matrix: salle de destination inconnue")
	}
	return b.client.SendMedia(ctx, room, m, data)
}
