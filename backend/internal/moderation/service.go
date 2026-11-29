// Package moderation gère les signalements et le Trust Score anti-arnaque.
//
// Le scoring n'utilise JAMAIS le contenu des messages : uniquement des
// signaux de surface (ancienneté, vérification du numéro, signalements).
package moderation

import (
	"errors"
	"log/slog"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PassMortGrim/Dring/backend/pkg/httputil"
)

func Register(app *fiber.App, pool *pgxpool.Pool, log *slog.Logger, auth fiber.Handler) {
	g := app.Group("/api/v1", auth)

	// POST /api/v1/reports : { "target_user_id": "...", "category": "..." }
	g.Post("/reports", func(c *fiber.Ctx) error {
		reporter := c.Locals("user_id").(string)
		m, err := httputil.ParseMap(c.Body())
		if err != nil {
			return fiber.NewError(fiber.StatusBadRequest, "invalid JSON body")
		}
		target := httputil.Str(m, "target_user_id")
		category := httputil.Str(m, "category")
		if target == "" || category == "" {
			return fiber.NewError(fiber.StatusBadRequest, "target_user_id and category are required")
		}
		if _, err := pool.Exec(c.Context(),
			"INSERT INTO reports (reporter_id, target_id, category) VALUES ($1, $2, $3)",
			reporter, target, category); err != nil {
			log.Error("report store failed", "err", err)
			return fiber.NewError(fiber.StatusInternalServerError, "report failed")
		}
		return c.SendStatus(fiber.StatusCreated)
	})

	// GET /api/v1/trust : Trust Score du demandeur (0-100), sans jamais
	// accéder au contenu des messages.
	g.Get("/trust", func(c *fiber.Ctx) error {
		userID := c.Locals("user_id").(string)
		var score int
		err := pool.QueryRow(c.Context(), `
			SELECT GREATEST(0, LEAST(100,
				50
				+ LEAST(20, (EXTRACT(EPOCH FROM (now() - u.created_at)) / 604800)::int)
				+ CASE WHEN u.phone_hash IS NOT NULL THEN 15 ELSE 0 END
				- 10 * (SELECT COUNT(*) FROM reports r WHERE r.target_id = u.id)
			))
			FROM users u WHERE u.id = $1`, userID).Scan(&score)
		if errors.Is(err, pgx.ErrNoRows) {
			return fiber.NewError(fiber.StatusNotFound, "unknown user")
		}
		if err != nil {
			log.Error("trust score failed", "err", err)
			return fiber.NewError(fiber.StatusInternalServerError, "trust score failed")
		}
		return c.JSON(fiber.Map{"user_id": userID, "trust_score": score})
	})
}
