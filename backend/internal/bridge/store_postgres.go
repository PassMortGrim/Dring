// Persistance PostgreSQL de la boîte à messages du pont.
//
// Contrairement aux enveloppes du relais (opaques), les messages du
// pont sont en clair pour le serveur : ils sont purgés au TTL
// applicatif (RGPD) et jamais mêlangés aux enveloppes E2EE. V1 : la
// colonne media (JSONB) porte le média éventuel (octets en base64).
package bridge

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgxpool"
)

const bridgeSchema = `CREATE TABLE IF NOT EXISTS bridge_messages (
    recipient  TEXT   NOT NULL,
    event_id   TEXT   NOT NULL,
    thread     TEXT   NOT NULL DEFAULT '',
    sender     TEXT   NOT NULL DEFAULT '',
    body       TEXT   NOT NULL DEFAULT '',
    media      JSONB,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (recipient, event_id)
);
ALTER TABLE IF EXISTS bridge_messages ADD COLUMN IF NOT EXISTS media JSONB;
CREATE INDEX IF NOT EXISTS idx_bridge_messages_expires ON bridge_messages (expires_at);`

// PostgresStore implémente Store au-dessus d'un pool pgx.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// L'implémentation PostgreSQL satisfait l'interface.
var _ Store = (*PostgresStore)(nil)

// NewPostgresStore crée le store et applique le schéma (idempotent).
func NewPostgresStore(ctx context.Context, pool *pgxpool.Pool) (*PostgresStore, error) {
	if _, err := pool.Exec(ctx, bridgeSchema); err != nil {
		return nil, err
	}
	return &PostgresStore{pool: pool}, nil
}

// mediaArg encode le média pour la colonne JSONB (nil si absent).
func mediaArg(m InboxMessage) []byte {
	if m.Media == nil {
		return nil
	}
	raw, err := json.Marshal(m.Media)
	if err != nil {
		return nil
	}
	return raw
}

// Accept range le message (dédupliqué, sous quota) ; toute erreur est
// silencieuse (false), comme le relais : le pont réessaiera.
func (s *PostgresStore) Accept(m InboxMessage, maxPerRecipient int) bool {
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var known int
	if err := tx.QueryRow(ctx,
		"SELECT count(*) FROM bridge_messages WHERE recipient = $1 AND event_id = $2",
		m.RecipientDeviceID, m.EventID,
	).Scan(&known); err != nil {
		return false
	}
	if known > 0 {
		return true // idempotent : déjà connu
	}

	var count int
	if err := tx.QueryRow(ctx,
		"SELECT count(*) FROM bridge_messages WHERE recipient = $1",
		m.RecipientDeviceID,
	).Scan(&count); err != nil {
		return false
	}
	if count >= maxPerRecipient {
		return false
	}

	if _, err := tx.Exec(ctx,
		"INSERT INTO bridge_messages (recipient, event_id, thread, sender, body, media, created_at, expires_at) "+
			"VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
		m.RecipientDeviceID, m.EventID, m.Thread, m.Sender, m.Text, mediaArg(m), m.CreatedAt, m.ExpiresAt,
	); err != nil {
		return false
	}
	return tx.Commit(ctx) == nil
}

// Fetch remet les messages d'un appareil (triés, non expirés) et les
// retire dans la même transaction : rien n'est livré deux fois.
func (s *PostgresStore) Fetch(recipient string, limit int) ([]InboxMessage, error) {
	ctx := context.Background()
	if limit <= 0 {
		limit = 200
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx,
		`SELECT event_id, thread, sender, body, media, created_at, expires_at FROM bridge_messages
			 WHERE recipient = $1 AND expires_at > EXTRACT(EPOCH FROM now())::bigint
			 ORDER BY created_at, event_id LIMIT $2`,
		recipient, limit,
	)
	if err != nil {
		return nil, err
	}
	var out []InboxMessage
	for rows.Next() {
		var (
			m        InboxMessage
			mediaRaw []byte
		)
		if err := rows.Scan(&m.EventID, &m.Thread, &m.Sender, &m.Text, &mediaRaw, &m.CreatedAt, &m.ExpiresAt); err != nil {
			rows.Close()
			return nil, err
		}
		if len(mediaRaw) > 0 {
			media := &InboxMedia{}
			if err := json.Unmarshal(mediaRaw, media); err != nil {
				rows.Close()
				return nil, err
			}
			m.Media = media
		}
		m.RecipientDeviceID = recipient
		out = append(out, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, m := range out {
		if _, err := tx.Exec(ctx,
			"DELETE FROM bridge_messages WHERE recipient = $1 AND event_id = $2",
			recipient, m.EventID,
		); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// PurgeExpired supprime les messages expirés et renvoie leur nombre.
func (s *PostgresStore) PurgeExpired(now int64) int {
	ctx := context.Background()
	tag, err := s.pool.Exec(ctx, "DELETE FROM bridge_messages WHERE expires_at <= $1", now)
	if err != nil {
		return 0
	}
	return int(tag.RowsAffected())
}

// PendingFor compte les messages en attente pour un appareil.
func (s *PostgresStore) PendingFor(recipient string) int {
	ctx := context.Background()
	var count int
	if err := s.pool.QueryRow(ctx,
		"SELECT count(*) FROM bridge_messages WHERE recipient = $1", recipient,
	).Scan(&count); err != nil {
		return 0
	}
	return count
}
