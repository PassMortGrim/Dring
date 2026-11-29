// Package message transporte les enveloppes chiffrées opaques.
//
// Le serveur ne peut ni déchiffrer, ni modifier le contenu : il authentifie
// l'expéditeur, applique l'anti-replay (nonce unique), puis range l'enveloppe
// dans la boîte aux lettres du destinataire. La remise est asynchrone
// (store-and-forward) : le destinataire récupère ses enveloppes à la
// reconnexion, ce qui couvre aussi le mode hors ligne.
package message

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PassMortGrim/Dring/backend/internal/config"
	"github.com/PassMortGrim/Dring/backend/pkg/httputil"
)

type Service struct {
	pool *pgxpool.Pool
	cfg  config.Config
	log  *slog.Logger
}

func Register(app *fiber.App, pool *pgxpool.Pool, cfg config.Config, log *slog.Logger, auth fiber.Handler) {
	s := &Service{pool: pool, cfg: cfg, log: log}
	g := app.Group("/api/v1/messages", auth)
	g.Post("/", s.handleSend)
	g.Get("/", s.handleFetch)
}

// handleSend range une enveloppe chiffrée dans la boîte aux lettres du
// destinataire. Corps attendu :
//   { "recipient_device_id": "...", "ciphertext": "<b64>", "nonce": "<b64>" }
func (s *Service) handleSend(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(string)
	m, err := httputil.ParseMap(c.Body())
	if err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid JSON body")
	}
	recipient := httputil.Str(m, "recipient_device_id")
	nonce := httputil.Str(m, "nonce")
	ciphertext, err := base64.StdEncoding.DecodeString(httputil.Str(m, "ciphertext"))
	if err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "ciphertext must be base64")
	}
	if recipient == "" || nonce == "" || len(ciphertext) == 0 {
		return fiber.NewError(fiber.StatusBadRequest, "recipient_device_id, ciphertext and nonce are required")
	}
	if int64(len(ciphertext)) > s.cfg.MaxEnvelopeSize {
		return fiber.NewError(fiber.StatusRequestEntityTooLarge, "envelope too large")
	}

	var id string
	err = s.pool.QueryRow(c.Context(), `
		INSERT INTO envelopes (recipient_device_id, sender_user_id, ciphertext, nonce, expires_at)
		VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))
		RETURNING id`,
		recipient, userID, ciphertext, nonce, int(s.cfg.EnvelopeTTL.Seconds())).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			// Nonce déjà vu : tentative de replay rejetée.
			return fiber.NewError(fiber.StatusConflict, "replayed nonce")
		}
		s.log.Error("envelope store failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "store failed")
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": id})
}

// handleFetch remet les enveloppes en attente et les marque comme délivrées.
func (s *Service) handleFetch(c *fiber.Ctx) error {
	deviceID := c.Locals("device_id").(string)
	rows, err := s.pool.Query(c.Context(), `
		UPDATE envelopes SET delivered = TRUE
		WHERE id IN (
			SELECT id FROM envelopes
			WHERE recipient_device_id = $1 AND delivered = FALSE AND expires_at > now()
			ORDER BY created_at
			LIMIT 200
		)
		RETURNING id, sender_user_id, ciphertext, nonce, created_at`, deviceID)
	if err != nil {
		s.log.Error("envelope fetch failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "fetch failed")
	}
	defer rows.Close()

	out := make([]fiber.Map, 0, 16)
	for rows.Next() {
		var id, from, nonce string
		var ct []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &from, &ct, &nonce, &createdAt); err != nil {
			continue
		}
		out = append(out, fiber.Map{
			"id":         id,
			"from":       from,
			"ciphertext": base64.StdEncoding.EncodeToString(ct),
			"nonce":      nonce,
			"created_at": createdAt.UTC().Format(time.RFC3339),
		})
	}
	return c.JSON(fiber.Map{"envelopes": out})
}
