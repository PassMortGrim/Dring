package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/PassMortGrim/Dring/backend/internal/bridge/matrix"
)

// newTestApp monte un serveur de pont de test avec le middleware
// d'authentification d'appareil (comme en production, le fetch
// exige un jeton valide).
func newTestApp(t *testing.T) (*fiber.App, *MemoryStore) {
	t.Helper()
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.Locals("device_id", "dev-test")
		return c.Next()
	})
	store := NewMemoryStore()
	Register(app, store, "secret-test", discardLogger())
	return app, store
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// postEnvelope envoie une enveloppe au pont de test.
func postEnvelope(t *testing.T, app *fiber.App, body any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/bridge/envelopes", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Dring-Bridge-Secret", "secret-test")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEnvelopesMediaRoundTrip(t *testing.T) {
	app, _ := newTestApp(t)

	// POST d'un m\u00e9dia (photo de 4 octets "PNG!").
	resp := postEnvelope(t, app, map[string]any{
		"event_id": "$m1", "recipient_device_id": "dev-test",
		"thread": "!room", "sender": "alice", "text": "une photo",
		"media": map[string]any{"mime": "image/png", "name": "photo.png", "data": []byte("PNG!")},
	})
	if resp.StatusCode != 201 {
		t.Fatalf("POST m\u00e9dia : HTTP %d", resp.StatusCode)
	}

	// GET : le m\u00e9dia repart en base64 avec ses m\u00e9tadonn\u00e9es.
	get := httptest.NewRequest("GET", "/api/v1/bridge/messages", nil)
	get.Header.Set("X-Dring-Bridge-Secret", "secret-test")
	got, err := app.Test(get)
	if err != nil || got.StatusCode != 200 {
		t.Fatalf("GET messages : %v, HTTP %d", err, got.StatusCode)
	}
	var out struct {
		Messages []struct {
			EventID string `json:"event_id"`
			Text    string `json:"text"`
			Media   *struct {
				Mime string `json:"mime"`
				Name string `json:"name"`
				Size int64  `json:"size"`
				Data string `json:"data"`
			} `json:"media"`
		} `json:"messages"`
	}
	body, _ := io.ReadAll(got.Body)
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Messages) != 1 || out.Messages[0].Media == nil {
		t.Fatalf("m\u00e9dia absent de la bo\u00eete : %s", body)
	}
	m := out.Messages[0].Media
	if m.Mime != "image/png" || m.Name != "photo.png" || m.Size != 4 || m.Data != "UE5H" {
		t.Fatalf("m\u00e9dia mal transmis : %+v", m)
	}
}

func TestEnvelopesMediaTooBig(t *testing.T) {
	app, _ := newTestApp(t)
	gros := make([]byte, matrix.MaxMediaBytes+1)
	resp := postEnvelope(t, app, map[string]any{
		"event_id": "$m2", "recipient_device_id": "dev-test",
		"media": map[string]any{"mime": "application/octet-stream", "name": "gros.bin", "data": gros},
	})
	if resp.StatusCode != 413 {
		t.Fatalf("m\u00e9dia trop gros : HTTP %d", resp.StatusCode)
	}
}

func TestEnvelopesTextOrMediaRequired(t *testing.T) {
	app, _ := newTestApp(t)
	// Ni texte ni m\u00e9dia : refus\u00e9.
	resp := postEnvelope(t, app, map[string]any{
		"event_id": "$m3", "recipient_device_id": "dev-test",
	})
	if resp.StatusCode != 400 {
		t.Fatalf("sans texte ni m\u00e9dia : HTTP %d", resp.StatusCode)
	}
	// M\u00e9dia seul (sans texte) : accept\u00e9.
	resp2 := postEnvelope(t, app, map[string]any{
		"event_id": "$m4", "recipient_device_id": "dev-test",
		"media": map[string]any{"mime": "audio/ogg", "name": "v.ogg", "data": []byte("OggS")},
	})
	if resp2.StatusCode != 201 {
		t.Fatalf("m\u00e9dia seul : HTTP %d", resp2.StatusCode)
	}
}