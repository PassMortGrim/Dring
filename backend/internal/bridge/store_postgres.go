// Store du pont en Postgres : même contrat que MemoryStore, mais les
// enveloppes survivent aux redémarrages. Le schéma est créé au vol
// (CREATE IF NOT EXISTS), comme pour le relais.
package bridge

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

const bridgeSchema = `
CREATE TABLE IF NOT EXISTS bridge_messages (
	id BIGSERIAL PRIMARY KEY,
	recipient_device_id TEXT NOT NULL,
	event_id TEXT NOT NULL,
	thread TEXT NOT NULL DEFAULT '',
	sender TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL DEFAULT '',
	media JSONB,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	expires_at TIMESTAMPTZ NOT NULL,
	UNIQUE (recipient_device_id, event_id)
);
ALTER TABLE IF EXISTS bridge_messages ADD COLUMN IF NOT EXISTS media JSONB;
CREATE INDEX IF NOT EXISTS bridge_messages_recipient_idx ON bridge_messages (recipient_device_id, id);
`

// PostgresStore est un Store persistant ; le pool vient du relais
// (même base de données).
type PostgresStore struct {
	db    *sql.DB
	nowFn func() time.Time
}

// NewPostgresStore vérifie la connexion et crée le schéma du pont.
func NewPostgresStore(ctx context.Context, db *sql.DB) (*PostgresStore, error) {
	if _, err := db.ExecContext(ctx, bridgeSchema); err != nil {
		return nil, err
	}
	return &PostgresStore{db: db, nowFn: func() time.Time { return time.Now().UTC() }}, nil
}

// Accept dépose l'enveloppe ; un doublon (même destinataire + event_id,
// contrainte UNIQUE) est ignoré (idempotence).
func (s *PostgresStore) Accept(recipientDeviceID string, m InboxMessage) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if m.Received.IsZero() {
		m.Received = s.nowFn()
	}
	var media any
	if m.Media != nil {
		raw, err := json.Marshal(m.Media)
		if err != nil {
			return false
		}
		media = raw
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO bridge_messages
		(recipient_device_id, event_id, thread, sender, body, media, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING
	`,
		recipientDeviceID, m.EventID, m.Thread, m.Sender, m.Text, media,
		m.Received, m.Received.Add(Expiration))
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

// Fetch retire et renvoie les enveloppes de l'appareil (sélection puis
// suppression en transaction, pour ne rien perdre ni livrer deux fois).
func (s *PostgresStore) Fetch(recipientDeviceID string) []InboxMessage {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `
		SELECT event_id, thread, sender, body, media, created_at
		FROM bridge_messages WHERE recipient_device_id = $1 ORDER BY id
	`, recipientDeviceID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []InboxMessage{}
	for rows.Next() {
		var (
			m        InboxMessage
			mediaRaw []byte
		)
		if err := rows.Scan(&m.EventID, &m.Thread, &m.Sender, &m.Text, &mediaRaw, &m.Received); err != nil {
			return nil
		}
		if len(mediaRaw) > 0 {
			media := &InboxMedia{}
			if err := json.Unmarshal(mediaRaw, media); err != nil {
				return nil
			}
			m.Media = media
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM bridge_messages WHERE recipient_device_id = $1
	`, recipientDeviceID); err != nil {
		return nil
	}
	if err := tx.Commit(); err != nil {
		return nil
	}
	return out
}

// PurgeExpired supprime les enveloppes expirées et renvoie leur nombre.
func (s *PostgresStore) PurgeExpired(olderThan time.Duration) int64 {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	limite := s.nowFn().Add(-olderThan)
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM bridge_messages WHERE created_at < $1
	`, limite)
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	return n
}