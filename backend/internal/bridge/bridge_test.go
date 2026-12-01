package bridge

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

const testSecret = "secret-pont-test"

func authStub(c *fiber.Ctx) error {
	c.Locals("device_id", "dev-1")
	return c.Next()
}

func newTestApp(t *testing.T, store Store) *fiber.App {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := fiber.New()
	Register(app, log, store, testSecret, 24*time.Hour, authStub)
	return app
}

func postEnvelope(app *fiber.App, secret, body string) *http.Response {
	req := httptest.NewRequest("POST", "/api/v1/bridge/envelopes", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set(SecretHeader, secret)
	}
	resp, _ := app.Test(req)
	return resp
}

func TestWebhookRequiresSecret(t *testing.T) {
	app := newTestApp(t, NewMemoryStore())
	if resp := postEnvelope(app, "", "{}"); resp.StatusCode != 401 {
		t.Fatalf("sans secret : %d, attendu 401", resp.StatusCode)
	}
	if resp := postEnvelope(app, "mauvais", "{}"); resp.StatusCode != 401 {
		t.Fatalf("mauvais secret : %d, attendu 401", resp.StatusCode)
	}
}

func TestWebhookValidations(t *testing.T) {
	app := newTestApp(t, NewMemoryStore())
	if resp := postEnvelope(app, testSecret, "pas du json"); resp.StatusCode != 400 {
		t.Fatalf("json invalide : %d, attendu 400", resp.StatusCode)
	}
	if resp := postEnvelope(app, testSecret, `{"event_id":"$1","recipient_device_id":"dev-1"}`); resp.StatusCode != 400 {
		t.Fatalf("texte manquant : %d, attendu 400", resp.StatusCode)
	}
}

func TestWebhookStoresAndDeviceFetches(t *testing.T) {
	store := NewMemoryStore()
	app := newTestApp(t, store)
	body := `{"event_id":"$1","recipient_device_id":"dev-1","thread":"!salle:hs","sender":"bene","text":"salut"}`
	if resp := postEnvelope(app, testSecret, body); resp.StatusCode != 201 {
		t.Fatalf("dépôt : %d, attendu 201", resp.StatusCode)
	}

	req := httptest.NewRequest("GET", "/api/v1/bridge/messages", nil)
	resp, _ := app.Test(req)
	if resp.StatusCode != 200 {
		t.Fatalf("récupération : %d, attendu 200", resp.StatusCode)
	}
	raw, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(raw), "\"event_id\":\"$1\"") || !strings.Contains(string(raw), "salut") {
		t.Fatalf("contenu : %s", raw)
	}

	// La remise vide la boîte : rien n'est livré deux fois.
	req2 := httptest.NewRequest("GET", "/api/v1/bridge/messages", nil)
	resp2, _ := app.Test(req2)
	raw2, _ := io.ReadAll(resp2.Body)
	if strings.Contains(string(raw2), "salut") {
		t.Fatalf("message livré deux fois : %s", raw2)
	}
}

func TestWebhookDedupIdempotent(t *testing.T) {
	store := NewMemoryStore()
	app := newTestApp(t, store)
	body := `{"event_id":"$1","recipient_device_id":"dev-1","sender":"bene","text":"salut"}`
	if resp := postEnvelope(app, testSecret, body); resp.StatusCode != 201 {
		t.Fatalf("dépôt 1 : %d", resp.StatusCode)
	}
	if resp := postEnvelope(app, testSecret, body); resp.StatusCode != 201 {
		t.Fatalf("re-dépôt (idempotent) : %d", resp.StatusCode)
	}
	if got := store.PendingFor("dev-1"); got != 1 {
		t.Fatalf("en attente : %d, attendu 1 (dédup)", got)
	}
}

func TestQuotaExceeded(t *testing.T) {
	app := newTestApp(t, NewMemoryStore())
	for i := 0; i < QuotaParDefaut; i++ {
		body := fmt.Sprintf(`{"event_id":"$%d","recipient_device_id":"dev-1","sender":"bene","text":"m%d"}`, i, i)
		if resp := postEnvelope(app, testSecret, body); resp.StatusCode != 201 {
			t.Fatalf("dépôt %d : %d", i, resp.StatusCode)
		}
	}
	body := fmt.Sprintf(`{"event_id":"$%d","recipient_device_id":"dev-1","sender":"bene","text":"trop"}`, QuotaParDefaut)
	if resp := postEnvelope(app, testSecret, body); resp.StatusCode != 429 {
		t.Fatalf("quota dépassé : %d, attendu 429", resp.StatusCode)
	}
}

func TestMemoryStorePurge(t *testing.T) {
	store := NewMemoryStore()
	now := time.Now().Unix()
	store.Accept(InboxMessage{EventID: "$vivant", RecipientDeviceID: "dev-1", Text: "a", CreatedAt: now, ExpiresAt: now + 3600}, 10)
	store.Accept(InboxMessage{EventID: "$expiré", RecipientDeviceID: "dev-1", Text: "b", CreatedAt: now - 7200, ExpiresAt: now - 3600}, 10)
	if got := store.PurgeExpired(now); got != 1 {
		t.Fatalf("purgé : %d, attendu 1", got)
	}
	if got := store.PendingFor("dev-1"); got != 1 {
		t.Fatalf("restants : %d, attendu 1", got)
	}
}

func TestDisabledWithoutSecret(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := fiber.New()
	Register(app, log, NewMemoryStore(), "", 24*time.Hour, authStub)
	req := httptest.NewRequest("POST", "/api/v1/bridge/envelopes", strings.NewReader("{}"))
	resp, _ := app.Test(req)
	if resp.StatusCode != 404 {
		t.Fatalf("pont désactivé : %d, attendu 404", resp.StatusCode)
	}
}

// Le store PostgreSQL est testé en CI (service postgres) ; ignoré en
// local sans DRING_DATABASE_URL.
func TestPostgresStore(t *testing.T) {
	dsn := os.Getenv("DRING_DATABASE_URL")
	if dsn == "" {
		t.Skip("DRING_DATABASE_URL absente : test PostgreSQL ignoré")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool : %v", err)
	}
	defer pool.Close()
	store, err := NewPostgresStore(ctx, pool)
	if err != nil {
		t.Fatalf("store : %v", err)
	}

	recipient := fmt.Sprintf("test-bridge-%d", time.Now().UnixNano())
	defer func() { _ = store.PurgeExpired(time.Now().Add(48 * time.Hour).Unix()) }()

	m := InboxMessage{EventID: "$1", RecipientDeviceID: recipient, Thread: "!salle:hs", Sender: "bene", Text: "salut", CreatedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if !store.Accept(m, 10) {
		t.Fatal("dépôt refusé")
	}
	if !store.Accept(m, 10) {
		t.Fatal("re-dépôt refusé (devrait être idempotent)")
	}
	if got := store.PendingFor(recipient); got != 1 {
		t.Fatalf("en attente : %d, attendu 1", got)
	}
	msgs, err := store.Fetch(recipient, 10)
	if err != nil || len(msgs) != 1 || msgs[0].Text != "salut" || msgs[0].Thread != "!salle:hs" {
		t.Fatalf("fetch : %v %+v", err, msgs)
	}
	if again, _ := store.Fetch(recipient, 10); len(again) != 0 {
		t.Fatalf("livré deux fois : %+v", again)
	}
	// Expiré : purgé, jamais livré.
	expired := InboxMessage{EventID: "$2", RecipientDeviceID: recipient, Text: "vieux", CreatedAt: 1, ExpiresAt: 2}
	store.Accept(expired, 10)
	if got := store.PurgeExpired(time.Now().Unix()); got < 1 {
		t.Fatalf("purge : %d", got)
	}
}
