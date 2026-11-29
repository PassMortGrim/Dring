// Persistance PostgreSQL des boîtes aux lettres du relais.
//
// Les enveloppes restent opaques : le contenu est chiffré de bout en bout,
// l'expéditeur scellé (sealed sender). Seules des métadonnées minimales
// (destinataire, identifiant applicatif, TTL) sont indexables, conformément
// à docs/conception.md ; tout est purgé à l'expiration (RGPD).
package relay

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

const relaySchema = `CREATE TABLE IF NOT EXISTS relay_envelopes (
    recipient   BYTEA   NOT NULL,
    id          BIGINT  NOT NULL,
    sender      BYTEA   NOT NULL,
    ciphertext  BYTEA   NOT NULL,
    created_at  BIGINT  NOT NULL,
    expires_at  BIGINT  NOT NULL,
    PRIMARY KEY (recipient, id)
);
CREATE INDEX IF NOT EXISTS idx_relay_envelopes_expires ON relay_envelopes (expires_at);`

// PostgresStore implémente Store au-dessus d'un pool pgx.
type PostgresStore struct {
	pool            *pgxpool.Pool
	maxPerRecipient int
}

// L'implémentation PostgreSQL satisfait l'interface.
var _ Store = (*PostgresStore)(nil)

// NewPostgresStore crée le store et applique le schéma (idempotent).
func NewPostgresStore(ctx context.Context, pool *pgxpool.Pool, maxPerRecipient int) (*PostgresStore, error) {
	if _, err := pool.Exec(ctx, relaySchema); err != nil {
		return nil, err
	}
	return &PostgresStore{pool: pool, maxPerRecipient: maxPerRecipient}, nil
}

// Accept range une enveloppe (dédupliquée par (recipient, id), idempotent),
// sous quota. Toute erreur est silencieuse : le relais refuse au lieu de
// planter, comme le Rust (accept -> bool).
func (s *PostgresStore) Accept(e Envelope) bool {
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var known int
	if err := tx.QueryRow(ctx,
		"SELECT count(*) FROM relay_envelopes WHERE recipient = $1 AND id = $2",
		e.Recipient[:], int64(e.ID),
	).Scan(&known); err != nil {
		return false
	}
	if known > 0 {
		return true // idempotent : déjà connu
	}

	var count int
	if err := tx.QueryRow(ctx,
		"SELECT count(*) FROM relay_envelopes WHERE recipient = $1",
		e.Recipient[:],
	).Scan(&count); err != nil {
		return false
	}
	if count >= s.maxPerRecipient {
		return false
	}

	if _, err := tx.Exec(ctx,
		"INSERT INTO relay_envelopes (recipient, id, sender, ciphertext, created_at, expires_at) "+
			"VALUES ($1, $2, $3, $4, $5, $6)",
		e.Recipient[:], int64(e.ID), e.Sender[:], e.Ciphertext, int64(e.CreatedAt), int64(e.ExpiresAt),
	); err != nil {
		return false
	}
	return tx.Commit(ctx) == nil
}

// Flush remet les enveloppes d'un destinataire (triées) et les supprime dans
// la même transaction : rien n'est livré deux fois.
func (s *PostgresStore) Flush(recipient [IdentityLen]byte) []Envelope {
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx,
		"SELECT id, sender, ciphertext, created_at, expires_at FROM relay_envelopes "+
			"WHERE recipient = $1 ORDER BY created_at, id",
		recipient[:],
	)
	if err != nil {
		return nil
	}
	var out []Envelope
	for rows.Next() {
		var e Envelope
		var id int64
		var sender, ciphertext []byte
		if err := rows.Scan(&id, &sender, &ciphertext, &e.CreatedAt, &e.ExpiresAt); err != nil {
			rows.Close()
			return nil
		}
		e.ID = uint64(id)
		e.Recipient = recipient
		copy(e.Sender[:], sender)
		e.Ciphertext = ciphertext
		out = append(out, e)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil
	}
	if _, err := tx.Exec(ctx, "DELETE FROM relay_envelopes WHERE recipient = $1", recipient[:]); err != nil {
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return nil
	}
	return out
}

// PurgeExpired supprime les enveloppes expirées et renvoie le nombre purgé.
func (s *PostgresStore) PurgeExpired(now uint64) int {
	tag, err := s.pool.Exec(context.Background(),
		"DELETE FROM relay_envelopes WHERE expires_at <= $1", int64(now))
	if err != nil {
		return 0
	}
	return int(tag.RowsAffected())
}

// PendingFor compte les enveloppes en attente d'un destinataire.
func (s *PostgresStore) PendingFor(recipient [IdentityLen]byte) int {
	var count int
	err := s.pool.QueryRow(context.Background(),
		"SELECT count(*) FROM relay_envelopes WHERE recipient = $1", recipient[:],
	).Scan(&count)
	if err != nil {
		return 0
	}
	return count
}
