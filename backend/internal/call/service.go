// Package call fournit la signalisation WebRTC pour les appels audio/vidéo E2EE.
//
// Le serveur relaie offre/réponse SDP et candidats ICE entre deux pairs.
// Il ne voit JAMAIS le média : le chiffrement DTLS-SRTP est natif au WebRTC
// et la connexion est établie directement entre les clients (relais TURN
// uniquement en secours, SFU LiveKit prévu pour les groupes).
package call

import (
	"encoding/json"
	"log/slog"
	"sync"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"
)

type Hub struct {
	mu    sync.RWMutex
	peers map[string]*websocket.Conn
}

func (h *Hub) set(id string, c *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.peers[id]; ok {
		_ = old.Close()
	}
	h.peers[id] = c
}

func (h *Hub) remove(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.peers, id)
}

func (h *Hub) relay(to string, raw []byte) bool {
	h.mu.RLock()
	target, ok := h.peers[to]
	h.mu.RUnlock()
	if !ok {
		return false
	}
	h.mu.Lock() // écritures sérialisées (MVP) ; TODO : mutex par connexion
	defer h.mu.Unlock()
	return target.WriteMessage(websocket.TextMessage, raw) == nil
}

// Register branche la signalisation sur /ws/call/:peerID.
// peerID est un identifiant d'appareil ; aucun contenu de média ne transite
// ici, et aucun identifiant n'est journalisé (protection des métadonnées).
func Register(app *fiber.App, log *slog.Logger) {
	hub := &Hub{peers: make(map[string]*websocket.Conn)}
	app.Get("/ws/call/:peerID", websocket.New(func(c *websocket.Conn) {
		peerID := c.Params("peerID")
		if peerID == "" {
			// Pas de statut HTTP possible ici : on ferme proprement.
			_ = c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "peerID manquant"))
			return
		}
		hub.set(peerID, c)
		defer hub.remove(peerID)
		for {
			_, raw, err := c.ReadMessage()
			if err != nil {
				return
			}
			// Format du message : { "to": "<peerID>", "type": "offer|answer|ice", ... }
			// L'enveloppe est relaiée telle quelle ; seuls les pairs la déchiffrent.
			var m map[string]any
			if json.Unmarshal(raw, &m) != nil {
				continue
			}
			to, _ := m["to"].(string)
			if to == "" {
				continue
			}
			if !hub.relay(to, raw) {
				log.Debug("call signaling target offline")
			}
		}
	}))
}
