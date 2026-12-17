// Command server est le point d'entrée du backend Dring.
//
// Le serveur est auto-hébergeable et fédérable : il ne voit jamais le
// contenu des messages, uniquement des enveloppes chiffrées opaques
// (voir README et docs/conception.md).
package main

import (
	"context"
	"encoding/hex"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/PassMortGrim/Dring/backend/internal/auth"
	"github.com/PassMortGrim/Dring/backend/internal/bridge"
	"github.com/PassMortGrim/Dring/backend/internal/call"
	"github.com/PassMortGrim/Dring/backend/internal/config"
	"github.com/PassMortGrim/Dring/backend/internal/media"
	"github.com/PassMortGrim/Dring/backend/internal/message"
	"github.com/PassMortGrim/Dring/backend/internal/moderation"
	"github.com/PassMortGrim/Dring/backend/internal/purge"
	"github.com/PassMortGrim/Dring/backend/internal/relay"
	"github.com/PassMortGrim/Dring/backend/pkg/logger"
)

func main() {
	cfg := config.Load()
	log := logger.New(cfg.LogLevel)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Error("database connection failed", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	// NATS est optionnel au démarrage : le serveur reste fonctionnel
	// (boîtes aux lettres PostgreSQL) même sans broker. Broker présent
	// (et DRING_FEDERATION != 0) : la fédération serveur-à-serveur est
	// armée — les enveloppes rejoignent le relais d'accueil du
	// destinataire (cf. internal/relay/federation.go, docs/federation.md).
	var bus relay.MessageBus
	if cfg.Federation == "0" {
		log.Info("fédération désactivée (DRING_FEDERATION=0)")
	} else if nc, err := nats.Connect(cfg.NatsURL, nats.Timeout(2*time.Second)); err == nil {
		defer nc.Close()
		log.Info("nats connected", "url", cfg.NatsURL)
		bus = relay.NewNatsBus(nc)
	} else {
		log.Warn("nats unavailable, running without broker queues", "err", err)
	}

	// Stockage des boîtes aux lettres du relais : PostgreSQL par défaut,
	// mémoire (Forwarder Rust-like) si DRING_RELAY_STORE=memory.
	relayStore, err := newRelayStore(ctx, pool, cfg, log)
	if err != nil {
		log.Error("relay store initialization failed", "err", err)
		os.Exit(1)
	}

	// Fédération serveur-à-serveur : annonce d'hébergement (Fetch) et
	// transfert des enveloppes au relais d'accueil du destinataire.
	// fed == nil : relais autonome, comportement inchangé.
	var fed *relay.Federation
	if bus != nil {
		id := cfg.FedRelayID
		if id == "" {
			id = relay.NewRelayID()
		}
		fed = relay.NewFederation(id, bus, log)
		if err := fed.Start(); err != nil {
			log.Warn("fédération inactive : abonnement NATS impossible", "err", err)
			fed = nil
		}
	}
	if fed != nil {
		relayStore = relay.NewFedStore(relayStore, fed)
	}

	app := fiber.New(fiber.Config{
		AppName:      "Dring",
		BodyLimit:    64 << 20, // fichiers chiffrés jusqu'à 50 Mo
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	})
	app.Use(recover.New())
	app.Use(func(c *fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Referrer-Policy", "no-referrer")
		c.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		return c.Next()
	})

	app.Get("/healthz", func(c *fiber.Ctx) error { return c.SendString("ok") })

	authMw := auth.Register(app, pool, cfg, log)
	message.Register(app, pool, cfg, log, authMw)
	media.Register(app, pool, log, authMw)
	moderation.Register(app, pool, log, authMw)
	call.Register(app, log)
	// Relais store-and-forward (protocole 0x10-0x12 du core Rust) :
	// enveloppes chiffrées de bout en bout, sealed sender, purge RGPD.
	// Clé statique Noise du relais (épinglage client) : DRING_RELAY_NOISE_SECRET.
	var relayNoise []byte
	if cfg.RelayNoiseSecret != "" {
		if secret, err := hex.DecodeString(cfg.RelayNoiseSecret); err == nil && len(secret) == 32 {
			relayNoise = secret
		} else {
			log.Warn("DRING_RELAY_NOISE_SECRET invalide : clé éphémère utilisée")
		}
	}
	relay.Register(app, log, relayStore, relayNoise)

	// Relais QUIC (optionnel) : le même protocole 0x10-0x12 sous Noise sur
	// des flux QUIC (établissement rapide, migration de connexion). Le
	// certificat auto-signé ne fait qu'ouvrir le tunnel : empreinte
	// SHA-256 journalisée pour l'épinglage côté client. DRING_QUIC_ADDR
	// vide : désactivé, le WebSocket reste la voie par défaut.
	if cfg.QuicAddr != "" {
		quicRelay, err := relay.StartQUIC(log, relayStore, relayNoise, cfg.QuicAddr)
		if err != nil {
			log.Error("quic relay startup failed", "err", err)
			os.Exit(1)
		}
		defer quicRelay.Close()
	}

	// Pont Matrix (v0, non chiffré côté Matrix) : boîte à messages dédiée
	// pour les entrées du pont, auth par secret partagé, purge au TTL.
	// DRING_BRIDGE_SECRET vide : pont désactivé (aucune route déposée).
	if cfg.BridgeSecret != "" {
		var bridgeStore bridge.Store
		if cfg.RelayStore == "memory" {
			bridgeStore = bridge.NewMemoryStore()
		} else {
			bs, err := bridge.NewPostgresStore(ctx, pool)
			if err != nil {
				log.Error("bridge store initialization failed", "err", err)
				os.Exit(1)
			}
			bridgeStore = bs
		}
		bridge.Register(app, log, bridgeStore, cfg.BridgeSecret, cfg.EnvelopeTTL, authMw)
	}

	// Purge RGPD : enveloppes expirées, métadonnées d'appels à J+7.
	purge.Start(pool, log, time.Hour)

	go func() {
		if err := app.Listen(cfg.Addr); err != nil {
			log.Error("http server stopped", "err", err)
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	if err := app.Shutdown(); err != nil {
		log.Warn("shutdown error", "err", err)
	}
	if fed != nil {
		fed.Stop()
	}
}

func newRelayStore(ctx context.Context, pool *pgxpool.Pool, cfg config.Config, log *slog.Logger) (relay.Store, error) {
	if cfg.RelayStore == "memory" {
		log.Info("relay store: memory")
		return relay.NewForwarder(relay.QuotaParDefaut), nil
	}
	store, err := relay.NewPostgresStore(ctx, pool, relay.QuotaParDefaut)
	if err != nil {
		return nil, err
	}
	log.Info("relay store: postgres")
	return store, nil
}
