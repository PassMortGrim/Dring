// Endpoints HTTP du pont : dépôt des messages entrants (secret partagé
// pont<->serveur) et remise aux appareils (authentification standard).
// V1 : texte et médias (m.image/m.file/m.audio/m.video, bornés à
// matrix.MaxMediaBytes, vérifiés au dépôt).
package bridge

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/PassMortGrim/Dring/backend/internal/bridge/matrix"
	"github.com/PassMortGrim/Dring/backend/pkg/httputil"
)

// QuotaParDefaut : messages en attente max par appareil.
const QuotaParDefaut = 100

// SecretHeader porte le secret partagé pont<->serveur.
const SecretHeader = "X-Dring-Bridge-Secret"

// parseMedia extrait et valide le média optionnel d'une enveloppe ;
// ok=false après avoir répondu une erreur au client.
func parseMedia(c *fiber.Ctx, raw any) (*InboxMedia, bool) {
	if raw == nil {
		return nil, true
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, false
	}
	media := &InboxMedia{}
	if err := json.Unmarshal(encoded, media); err != nil {
		_ = fiber.NewError(fiber.StatusBadRequest, "invalid media")
		_ = c.SendStatus(fiber.StatusBadRequest)
		return nil, false
	}
	if len(media.Data) == 0 || len(media.Data) > matrix.MaxMediaBytes {
		_ = c.SendStatus(fiber.StatusRequestEntityTooLarge)
		return nil, false
	}
	if len(media.Name) > 255 || len(media.MimeType) > 100 {
		_ = c.SendStatus(fiber.StatusBadRequest)
		return nil, false
	}
	if media.Size == 0 {
		media.Size = int64(len(media.Data))
	}
	return media, true
}

// Register branche le pont :
//   - POST /api/v1/bridge/envelopes : le pont dépose un message entrant
//     (auth X-Dring-Bridge-Secret, en clair pour le serveur) ;
//   - GET /api/v1/bridge/messages : l'appareil Dring récupère sa boîte
//     (auth utilisateur standard, comme /api/v1/messages).
//
// secret vide : le pont est désactivé, aucune route n'est déposée.
// ttl : durée de rétention applicative des messages (purge RGPD).
func Register(app *fiber.App, log *slog.Logger, store Store, secret string, ttl time.Duration, auth fiber.Handler) {
	if secret == "" {
		log.Info("pont : désactivé (DRING_BRIDGE_SECRET vide)")
		return
	}

	g := app.Group("/api/v1/bridge")
	g.Post("/envelopes", func(c *fiber.Ctx) error {
		if subtle.ConstantTimeCompare([]byte(c.Get(SecretHeader)), []byte(secret)) != 1 {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid bridge secret")
		}
		m, err := httputil.ParseMap(c.Body())
		if err != nil {
			return fiber.NewError(fiber.StatusBadRequest, "invalid JSON body")
		}
		media, ok := parseMedia(c, m["media"])
		if !ok {
			return nil
		}
		now := time.Now()
		msg := InboxMessage{
			EventID:           httputil.Str(m, "event_id"),
			RecipientDeviceID: httputil.Str(m, "recipient_device_id"),
			Thread:            httputil.Str(m, "thread"),
			Sender:            httputil.Str(m, "sender"),
			Text:              httputil.Str(m, "text"),
			Media:             media,
			CreatedAt:         now.Unix(),
			ExpiresAt:         now.Add(ttl).Unix(),
		}
		if msg.EventID == "" || msg.RecipientDeviceID == "" || (msg.Text == "" && msg.Media == nil) {
			return fiber.NewError(fiber.StatusBadRequest, "event_id, recipient_device_id and text or media are required")
		}
		if !store.Accept(msg, QuotaParDefaut) {
			return fiber.NewError(fiber.StatusTooManyRequests, "bridge inbox quota exceeded")
		}
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"event_id": msg.EventID})
	})

	g.Get("/messages", auth, func(c *fiber.Ctx) error {
		deviceID := c.Locals("device_id").(string)
		msgs, err := store.Fetch(deviceID, 200)
		if err != nil {
			log.Error("bridge fetch failed", "err", err)
			return fiber.NewError(fiber.StatusInternalServerError, "fetch failed")
		}
		out := make([]fiber.Map, 0, len(msgs))
		for _, m := range msgs {
			entry := fiber.Map{
				"event_id":   m.EventID,
				"thread":     m.Thread,
				"sender":     m.Sender,
				"text":       m.Text,
				"created_at": time.Unix(m.CreatedAt, 0).UTC().Format(time.RFC3339),
			}
			if m.Media != nil {
				entry["media"] = fiber.Map{
					"mime": m.Media.MimeType,
					"name": m.Media.Name,
					"size": m.Media.Size,
					"data": m.Media.Data, // []byte sérialisé en base64
				}
			}
			out = append(out, entry)
		}
		return c.JSON(fiber.Map{"messages": out})
	})

	// Purge RGPD périodique des messages expirés.
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			if n := store.PurgeExpired(time.Now().Unix()); n > 0 {
				log.Info("bridge purge", "removed", n)
			}
		}
	}()

	log.Info("pont : branché (boîte dédiée, texte et médias, TTL applicatif)")
}
