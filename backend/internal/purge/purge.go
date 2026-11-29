// Package purge applique les durées de conservation RGPD :
// enveloppes expirées et métadonnées d'appels à J+7.
package purge

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Start lance la purge périodique en arrière-plan.
func Start(pool *pgxpool.Pool, log *slog.Logger, every time.Duration) {
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for range ticker.C {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			if _, err := pool.Exec(ctx, "DELETE FROM envelopes WHERE expires_at < now()"); err != nil {
				log.Warn("envelope purge failed", "err", err)
			}
			if _, err := pool.Exec(ctx,
				"DELETE FROM call_meta WHERE started_at < now() - interval '7 days'"); err != nil {
				log.Warn("call metadata purge failed", "err", err)
			}
			cancel()
		}
	}()
}
