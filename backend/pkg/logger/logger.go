// Package logger fournit un logger structuré sans données personnelles.
//
// Règle projet (docs/modele-menace.md) : ce logger ne doit JAMAIS recevoir
// de contenu de message, de numéro de téléphone, d'IP en clair ni d'identifiant
// d'appareil complet. Les appelants pseudonymisent avant de logger.
package logger

import (
	"log/slog"
	"os"
	"strings"
)

func New(level string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lv}))
}
