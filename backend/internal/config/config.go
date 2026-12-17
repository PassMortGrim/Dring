// Package config charge la configuration du serveur depuis l'environnement.
// Aucun secret en dur : en production, tout est injecté par OpenBao.
package config

import (
	"os"
	"time"
)

type Config struct {
	Addr            string
	DatabaseURL     string
	NatsURL         string
	DevOTP          string // MVP uniquement ; production : fournisseur SMS français
	EnvelopeTTL     time.Duration
	MaxEnvelopeSize int64
	// Stockage des boîtes aux lettres du relais : "postgres" (défaut,
	// persistant) ou "memory" (miroir du Forwarder Rust, jetable).
	RelayStore string
	// Clé statique Noise X25519 du relais (hex 64). Persistée, elle permet
	// l'épinglage côté client ; vide = clé éphémère par démarrage.
	RelayNoiseSecret string
	// Relais QUIC : adresse d'écoute (ex. ":8443"). Vide : désactivé,
	// le transport WebSocket reste la voie par défaut.
	QuicAddr string
	// Secret partagé du pont Matrix (webhook d'entrée du pont) ;
	// vide : le pont est désactivé côté serveur.
	BridgeSecret string
	// Fédération serveur-à-serveur (NATS) : "1" (défaut) si le broker est
	// joignable, "0" pour forcer un relais autonome. FedRelayID : identité
	// du relais dans la fédération (générée au démarrage si vide).
	Federation string
	FedRelayID string
	LogLevel   string
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func Load() Config {
	return Config{
		Addr:            env("DRING_ADDR", ":8080"),
		DatabaseURL:     env("DRING_DATABASE_URL", "postgres://dring:dring_dev_password_change_in_prod@localhost:5432/dring?sslmode=disable"),
		NatsURL:         env("DRING_NATS_URL", "nats://localhost:4222"),
		DevOTP:          env("DRING_DEV_OTP", "000000"),
		EnvelopeTTL:     30 * 24 * time.Hour,
		MaxEnvelopeSize: 256 * 1024,
		RelayStore:      env("DRING_RELAY_STORE", "postgres"),
		RelayNoiseSecret: env("DRING_RELAY_NOISE_SECRET", ""),
		QuicAddr:         env("DRING_QUIC_ADDR", ""),
		BridgeSecret:     env("DRING_BRIDGE_SECRET", ""),
		Federation:       env("DRING_FEDERATION", "1"),
		FedRelayID:       env("DRING_FED_ID", ""),
		LogLevel:        env("DRING_LOG_LEVEL", "info"),
	}
}
