// Package auth gère l'identité cryptographique et les sessions Dring.
//
// Deux niveaux d'identité (voir README) :
//   - pseudonyme : aucune donnée personnelle, seule la clé publique Ed25519 compte ;
//   - vérifiée   : numéro haché côté client (Argon2id), jamais stocké en clair.
//
// MVP : OTP de développement (DRING_DEV_OTP). La production branchera un
// fournisseur SMS français (Brevo, Octopush).
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PassMortGrim/Dring/backend/internal/config"
	"github.com/PassMortGrim/Dring/backend/pkg/httputil"
)

const sessionTTL = 30 * 24 * time.Hour

type Service struct {
	pool *pgxpool.Pool
	cfg  config.Config
	log  *slog.Logger
}

// Register installe les routes d'authentification et renvoie le middleware
// d'authentification à utiliser par les autres modules.
func Register(app *fiber.App, pool *pgxpool.Pool, cfg config.Config, log *slog.Logger) fiber.Handler {
	s := &Service{pool: pool, cfg: cfg, log: log}
	g := app.Group("/api/v1/auth")
	g.Post("/register", s.handleRegister)
	g.Post("/login", s.handleLogin)
	g.Post("/logout", s.AuthRequired(), s.handleLogout)
	return s.AuthRequired()
}

// handleRegister crée (ou retrouve) un utilisateur, enregistre un appareil
// et ouvre une session. Réponse : user_id, device_id, token, expires_at.
func (s *Service) handleRegister(c *fiber.Ctx) error {
	m, err := httputil.ParseMap(c.Body())
	if err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid JSON body")
	}
	identityKey := httputil.Str(m, "identity_key")
	devicePub := httputil.Str(m, "device_pubkey")
	pseudonymous := httputil.Bool(m, "pseudonymous")
	phoneHash := httputil.Str(m, "phone_hash")
	otp := httputil.Str(m, "otp")

	if identityKey == "" || devicePub == "" {
		return fiber.NewError(fiber.StatusBadRequest, "identity_key and device_pubkey are required")
	}
	if !pseudonymous {
		if phoneHash == "" {
			return fiber.NewError(fiber.StatusBadRequest, "phone_hash is required for a verified identity")
		}
		if subtle.ConstantTimeCompare([]byte(otp), []byte(s.cfg.DevOTP)) != 1 {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid OTP")
		}
	} else {
		phoneHash = ""
	}

	userID, err := s.upsertUser(c, identityKey, phoneHash, pseudonymous)
	if err != nil {
		s.log.Error("register user failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "could not register user")
	}
	deviceID, err := s.addDevice(c, userID, devicePub)
	if err != nil {
		s.log.Error("register device failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "could not register device")
	}
	token, expiresAt, err := s.createSession(c, userID, deviceID)
	if err != nil {
		s.log.Error("create session failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "could not create session")
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"user_id":    userID,
		"device_id":  deviceID,
		"token":      token,
		"expires_at": expiresAt,
	})
}

// handleLogin ouvre une session pour une identité existante.
func (s *Service) handleLogin(c *fiber.Ctx) error {
	m, err := httputil.ParseMap(c.Body())
	if err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid JSON body")
	}
	identityKey := httputil.Str(m, "identity_key")
	devicePub := httputil.Str(m, "device_pubkey")
	otp := httputil.Str(m, "otp")

	if identityKey == "" || devicePub == "" {
		return fiber.NewError(fiber.StatusBadRequest, "identity_key and device_pubkey are required")
	}
	if subtle.ConstantTimeCompare([]byte(otp), []byte(s.cfg.DevOTP)) != 1 {
		return fiber.NewError(fiber.StatusUnauthorized, "invalid OTP")
	}

	var userID string
	err = s.pool.QueryRow(c.Context(),
		"SELECT id FROM users WHERE identity_key = $1", identityKey).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return fiber.NewError(fiber.StatusUnauthorized, "unknown identity")
	}
	if err != nil {
		s.log.Error("login lookup failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "login failed")
	}

	deviceID, err := s.addDevice(c, userID, devicePub)
	if err != nil {
		s.log.Error("register device failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "could not register device")
	}
	token, expiresAt, err := s.createSession(c, userID, deviceID)
	if err != nil {
		s.log.Error("create session failed", "err", err)
		return fiber.NewError(fiber.StatusInternalServerError, "could not create session")
	}
	return c.JSON(fiber.Map{
		"user_id": userID, "device_id": deviceID, "token": token, "expires_at": expiresAt,
	})
}

func (s *Service) handleLogout(c *fiber.Ctx) error {
	tokenHash := c.Locals("token_hash").(string)
	if _, err := s.pool.Exec(c.Context(),
		"DELETE FROM sessions WHERE token_hash = $1", tokenHash); err != nil {
		return fiber.NewError(fiber.StatusInternalServerError, "logout failed")
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// AuthRequired vérifie le jeton Bearer et injecte user_id / device_id.
// Le jeton en clair n'est jamais stocké : seul son hachage SHA-256 l'est.
func (s *Service) AuthRequired() fiber.Handler {
	return func(c *fiber.Ctx) error {
		header := c.Get("Authorization")
		const prefix = "Bearer "
		if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
			return fiber.NewError(fiber.StatusUnauthorized, "missing bearer token")
		}
		sum := sha256.Sum256([]byte(header[len(prefix):]))
		tokenHash := hex.EncodeToString(sum[:])

		var userID, deviceID string
		err := s.pool.QueryRow(c.Context(),
			"SELECT user_id, device_id FROM sessions WHERE token_hash = $1 AND expires_at > now()",
			tokenHash).Scan(&userID, &deviceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		}
		if err != nil {
			s.log.Error("session lookup failed", "err", err)
			return fiber.NewError(fiber.StatusInternalServerError, "session lookup failed")
		}
		c.Locals("user_id", userID)
		c.Locals("device_id", deviceID)
		c.Locals("token_hash", tokenHash)
		return c.Next()
	}
}

func (s *Service) upsertUser(c *fiber.Ctx, identityKey, phoneHash string, pseudonymous bool) (string, error) {
	var id string
	err := s.pool.QueryRow(c.Context(), `
		INSERT INTO users (identity_key, phone_hash, pseudonymous)
		VALUES ($1, NULLIF($2, ''), $3)
		ON CONFLICT (identity_key) DO UPDATE SET pseudonymous = EXCLUDED.pseudonymous
		RETURNING id`,
		identityKey, phoneHash, pseudonymous).Scan(&id)
	return id, err
}

func (s *Service) addDevice(c *fiber.Ctx, userID, devicePub string) (string, error) {
	var id string
	err := s.pool.QueryRow(c.Context(),
		"INSERT INTO devices (user_id, device_pubkey) VALUES ($1, $2) RETURNING id",
		userID, devicePub).Scan(&id)
	return id, err
}

func (s *Service) createSession(c *fiber.Ctx, userID, deviceID string) (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	token := hex.EncodeToString(raw)
	sum := sha256.Sum256(raw)
	tokenHash := hex.EncodeToString(sum[:])
	expiresAt := time.Now().Add(sessionTTL).UTC()
	if _, err := s.pool.Exec(c.Context(),
		"INSERT INTO sessions (token_hash, user_id, device_id, expires_at) VALUES ($1, $2, $3, $4)",
		tokenHash, userID, deviceID, expiresAt); err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}
