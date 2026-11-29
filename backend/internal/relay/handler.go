// Transport WebSocket du relais : une connexion, des messages binaires.
package relay

import (
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"
)

// QuotaParDefaut : enveloppes en attente max par destinataire (parité avec
// le Forwarder::new(100) des tests Rust).
const QuotaParDefaut = 100

// Register branche le relais sur /ws/relay et démarre la purge périodique
// des enveloppes expirées (TTL applicatif / RGPD). Le store (mémoire ou
// PostgreSQL) est injecté par le serveur selon la configuration.
func Register(app *fiber.App, log *slog.Logger, store Store) {
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			if n := store.PurgeExpired(uint64(time.Now().Unix())); n > 0 {
				log.Debug("purge relais", "expirees", n)
			}
		}
	}()

	app.Get("/ws/relay", websocket.New(func(c *websocket.Conn) error {
		// 0x10 Put : 1 + 4 + enveloppe maximale.
		c.SetReadLimit(5 + MaxEnvelopeSize)
		for {
			msgType, msg, err := c.ReadMessage()
			if err != nil {
				return nil
			}
			if msgType != websocket.BinaryMessage {
				continue // texte : ignoré, la connexion reste ouverte
			}
			resp, ok := HandleMessage(store, msg, uint64(time.Now().Unix()))
			if !ok {
				// Message invalide : le relais Rust coupe aussi la connexion.
				return nil
			}
			if err := c.WriteMessage(websocket.BinaryMessage, resp); err != nil {
				return nil
			}
		}
	}))
}
