package relay

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Testé avec le service PostgreSQL de la CI (DRING_DATABASE_URL défini) ;
// sauté en local sans base, comme les tests d'intégration du backend.
func testPool(t *testing.T) *pgxpool.Pool {
	url := os.Getenv("DRING_DATABASE_URL")
	if url == "" {
		t.Skip("DRING_DATABASE_URL absent : test PostgreSQL ignoré")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatalf("connexion PostgreSQL : %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestPostgresStoreLifecycle(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	store, err := NewPostgresStore(ctx, pool, 2)
	if err != nil {
		t.Fatalf("schéma : %v", err)
	}

	// Boîte dédiée au test : destinataire aléatoire.
	var recipient [IdentityLen]byte
	for i := range recipient {
		recipient[i] = byte(i * 7)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM relay_envelopes WHERE recipient = $1", recipient[:])
	})

	// Les enveloppes visent explicitement ce destinataire (testEnvelope
	// ne connaît pas la boîte dédiée du test).
	env := func(id uint64) Envelope {
		e := testEnvelope(id, 1, 10*id, 1<<40)
		e.Recipient = recipient
		return e
	}
	if !store.Accept(env(1)) || !store.Accept(env(2)) {
		t.Fatal("insertions initiales refusées")
	}
	if !store.Accept(env(1)) {
		t.Fatal("doublon refusé (attendu : idempotent)")
	}
	if store.Accept(env(3)) {
		t.Fatal("quota non appliqué")
	}
	if store.PendingFor(recipient) != 2 {
		t.Fatalf("en attente = %d, veut 2", store.PendingFor(recipient))
	}

	delivered := store.Flush(recipient)
	if len(delivered) != 2 || delivered[0].ID != 1 || delivered[1].ID != 2 {
		t.Fatal("livraison non triée ou incomplète")
	}
	if store.PendingFor(recipient) != 0 || len(store.Flush(recipient)) != 0 {
		t.Fatal("boîte non vidée")
	}
}

func TestPostgresStorePurgeExpired(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	store, err := NewPostgresStore(ctx, pool, 10)
	if err != nil {
		t.Fatalf("schéma : %v", err)
	}

	var recipient [IdentityLen]byte
	for i := range recipient {
		recipient[i] = byte(i * 13)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM relay_envelopes WHERE recipient = $1", recipient[:])
	})

	// Une enveloppe déjà expirée (expires_at = 100), une valide (grand TTL).
	expired := testEnvelope(1, 1, 0, 100)
	expired.Recipient = recipient
	valid := testEnvelope(2, 1, 0, 1<<40)
	valid.Recipient = recipient
	if !store.Accept(expired) || !store.Accept(valid) {
		t.Fatal("insertions refusées")
	}
	if got := store.PurgeExpired(500); got < 1 {
		t.Fatalf("purge = %d, veut au moins 1", got)
	}
	if store.PendingFor(recipient) != 1 {
		t.Fatalf("en attente = %d, veut 1", store.PendingFor(recipient))
	}
}
