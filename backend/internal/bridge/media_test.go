package bridge

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/PassMortGrim/Dring/backend/internal/bridge/matrix"
)

// postMedia construit une enveloppe JSON avec média éventuel.
func postMedia(t *testing.T, app *fiber.App, env map[string]any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return postEnvelope(app, testSecret, string(raw))
}

func TestEnvelopesMediaRoundTrip(t *testing.T) {
	app := newTestApp(t, NewMemoryStore())
	// Photo de 4 octets "PNG!" : base64 "UE5HIQ==".
	resp := postMedia(t, app, map[string]any{
		"event_id": "$m1", "recipient_device_id": "dev-1",
		"thread": "!salle:hs", "sender": "bene", "text": "une photo",
		"media": map[string]any{"mime": "image/png", "name": "photo.png", "data": []byte("PNG!")},
	})
	if resp.StatusCode != 201 {
		t.Fatalf("dépôt média : %d, attendu 201", resp.StatusCode)
	}

	req := httptest.NewRequest("GET", "/api/v1/bridge/messages", nil)
	got, _ := app.Test(req)
	raw, _ := io.ReadAll(got.Body)
	var out struct {
		Messages []struct {
			EventID string `json:"event_id"`
			Media   *struct {
				Mime string `json:"mime"`
				Name string `json:"name"`
				Size int64  `json:"size"`
				Data string `json:"data"`
			} `json:"media"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("réponse : %s", raw)
	}
	if len(out.Messages) != 1 || out.Messages[0].Media == nil {
		t.Fatalf("média absent : %s", raw)
	}
	m := out.Messages[0].Media
	if m.Mime != "image/png" || m.Name != "photo.png" || m.Size != 4 || m.Data != "UE5HIQ==" {
		t.Fatalf("média : %+v", m)
	}
}

func TestEnvelopesMediaAloneAccepted(t *testing.T) {
	app := newTestApp(t, NewMemoryStore())
	// Média sans texte : accepté (note vocale par exemple).
	resp := postMedia(t, app, map[string]any{
		"event_id": "$m2", "recipient_device_id": "dev-1",
		"media": map[string]any{"mime": "audio/ogg", "name": "v.ogg", "data": []byte("OggS")},
	})
	if resp.StatusCode != 201 {
		t.Fatalf("média seul : %d, attendu 201", resp.StatusCode)
	}
	// Ni texte ni média : refusé.
	resp2 := postMedia(t, app, map[string]any{
		"event_id": "$m3", "recipient_device_id": "dev-1",
	})
	if resp2.StatusCode != 400 {
		t.Fatalf("sans texte ni média : %d, attendu 400", resp2.StatusCode)
	}
}

func TestEnvelopesMediaTooBig(t *testing.T) {
	app := newTestApp(t, NewMemoryStore())
	gros := make([]byte, matrix.MaxMediaBytes+1)
	raw, err := json.Marshal(map[string]any{
		"event_id": "$m4", "recipient_device_id": "dev-1",
		"media": map[string]any{"mime": "application/octet-stream", "name": "gros.bin", "data": gros},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/bridge/envelopes", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SecretHeader, testSecret)
	resp, err := app.Test(req)
	if err != nil {
		// Rejet au niveau transport : le corps dépasse la limite de
		// l'application de test, le média est bien refusé.
		return
	}
	if resp.StatusCode != 413 {
		t.Fatalf("média trop gros : %d, attendu 413", resp.StatusCode)
	}
}
