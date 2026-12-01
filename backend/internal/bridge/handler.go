// Webhook d'entrée du pont : les messages Matrix (texte ou média)
// déposés ici attendent dans une boîte par appareil, puis sont
// retirés par le client Dring (long-poll léger par fetch).
package bridge

import (
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"

	"github.com/PassMortGrim/Dring/backend/internal/bridge/matrix"
)

// PurgeInterval : fréquence de nettoyage des enveloppes expirées.
const PurgeInterval = time.Hour

// Expiration : durée de rétention des enveloppes non retirées.
const Expiration = 7 * 24 * time.Hour

// Register branche les routes du pont : secret vide = pont désactivé
// (aucune route exposée).
func Register(app *fiber.App, store Store, secret string, logger *slog.Logger) {
	if strings.TrimSpace(secret) == "" {
		logger.Info("pont désactivé : DRING_BRIDGE_SECRET vide")
		return
	}
	var purgeOnce sync.Once
	purgeOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(PurgeInterval)
			defer ticker.Stop()
			for range ticker.C {
				if n := store.PurgeExpired(Expiration); n > 0 {
					logger.Info("pont : enveloppes expirées purgées", "nombre", n)
				}
			}
		}()
	})
	mw := func(c *fiber.Ctx) error {
		if c.Get("X-Dring-Bridge-Secret") != secret {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "secret de pont invalide"})
		}
		return c.Next()
	}
	app.Post("/api/v1/bridge/envelopes", mw, func(c *fiber.Ctx) error {
		var body struct {
			EventID           string      `json:"event_id"`
			RecipientDeviceID string      `json:"recipient_device_id"`
			Thread            string      `json:"thread"`
			Sender            string      `json:"sender"`
			Text              string      `json:"text"`
			Media             *InboxMedia `json:"media,omitempty"`
		}
		if err := json.Unmarshal(c.Body(), &body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "corps JSON invalide"})
		}
		if strings.TrimSpace(body.EventID) == "" || strings.TrimSpace(body.RecipientDeviceID) == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "event_id et recipient_device_id requis"})
		}
		if body.Media == nil && strings.TrimSpace(body.Text) == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "texte ou média requis"})
		}
		if body.Media != nil {
			if len(body.Media.Data) == 0 {
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "média vide"})
			}
			if len(body.Media.Data) > matrix.MaxMediaBytes {
				return c.Status(fiber.StatusRequestEntityTooLarge).JSON(
					fiber.Map{"error": "média trop gros", "max": matrix.MaxMediaBytes})
			}
			if len(body.Media.Name) > 255 {
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "nom de fichier trop long"})
			}
			if len(body.Media.MimeType) > 100 {
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "type MIME trop long"})
			}
			if body.Media.Size == 0 {
				body.Media.Size = int64(len(body.Media.Data))
			}
		}
		msg := InboxMessage{
			EventID: body.EventID,
			Thread:  body.Thread,
			Sender:  body.Sender,
			Text:    body.Text,
			Media:   body.Media,
		}
		if !store.Accept(body.RecipientDeviceID, msg) {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "doublon ou quota dépassé"})
		}
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"status": "accepté"})
	})
	app.Get("/api/v1/bridge/messages", mw, func(c *fiber.Ctx) error {
		deviceID, ok := c.Locals("device_id").(string)
		if !ok || strings.TrimSpace(deviceID) == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "appareil non identifié"})
		}
		msgs := store.Fetch(deviceID)
		out := make([]fiber.Map, 0, len(msgs))
		for _, m := range msgs {
			entry := fiber.Map{
				"event_id": m.EventID,
				"thread":   m.Thread,
				"sender":   m.Sender,
				"text":     m.Text,
				"received": m.Received,
			}
			if m.Media != nil {
				entry["media"] = fiber.Map{
					"mime": m.Media.MimeType,
					"name": m.Media.Name,
					"size": m.Media.Size,
					"data": m.Media.Data, // []byte sérialisé en base64 par encoding/json
				}
			}
			out = append(out, entry)
		}
		return c.JSON(fiber.Map{"messages": out})
	})
	logger.Info("pont activé", "boîte", "webhook + fetch")
}

// keep fasthttp import (fiber dependency directe pour les tests de statut)
var _ = fasthttp.StatusCreated
