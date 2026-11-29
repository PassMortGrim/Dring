// Package media stocke les fichiers chiffrés côté client.
// Le serveur ne stocke que des blobs chiffrés (aucune lecture possible).
// MVP : PostgreSQL BYTEA ; production : MinIO (S3) - TODO.
package media

import (
	"errors"
	"log/slog"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const maxMediaSize = 50 << 20 // 50 Mo

func Register(app *fiber.App, pool *pgxpool.Pool, log *slog.Logger, auth fiber.Handler) {
	g := app.Group("/api/v1/media", auth)

	// Upload d'un blob chiffré (corps brut, déjà chiffré par le client).
	g.Post("/", func(c *fiber.Ctx) error {
		data := c.Body()
		if len(data) == 0 {
			return fiber.NewError(fiber.StatusBadRequest, "empty body")
		}
		if len(data) > maxMediaSize {
			return fiber.NewError(fiber.StatusRequestEntityTooLarge, "max 50 MB")
		}
		userID := c.Locals("user_id").(string)
		var id string
		if err := pool.QueryRow(c.Context(),
			"INSERT INTO media (owner_id, data) VALUES ($1, $2) RETURNING id",
			userID, data).Scan(&id); err != nil {
			log.Error("media store failed", "err", err)
			return fiber.NewError(fiber.StatusInternalServerError, "store failed")
		}
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": id})
	})

	// Téléchargement d'un blob chiffré (déchiffrement côté client).
	g.Get("/:id", func(c *fiber.Ctx) error {
		var data []byte
		err := pool.QueryRow(c.Context(),
			"SELECT data FROM media WHERE id = $1", c.Params("id")).Scan(&data)
		if errors.Is(err, pgx.ErrNoRows) {
			return fiber.NewError(fiber.StatusNotFound, "not found")
		}
		if err != nil {
			log.Error("media read failed", "err", err)
			return fiber.NewError(fiber.StatusInternalServerError, "read failed")
		}
		c.Set(fiber.HeaderContentType, "application/octet-stream")
		return c.Send(data)
	})
}
