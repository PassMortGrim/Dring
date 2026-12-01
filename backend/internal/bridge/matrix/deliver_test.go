package matrix

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDelivererPostsToWebhook(t *testing.T) {
	var gotPath, gotSecret string
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotSecret = r.Header.Get("X-Dring-Bridge-Secret")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": "$1"})
	}))
	defer srv.Close()

	d, err := NewDeliverer(srv.URL+"/api/v1/bridge/envelopes", "sec", "dev-1", srv.Client())
	if err != nil {
		t.Fatalf("deliverer : %v", err)
	}
	if err := d.Deliver(context.Background(), Message{EventID: "$1", Thread: "!salle:hs", Sender: "bene", Text: "salut"}); err != nil {
		t.Fatalf("deliver : %v", err)
	}
	if gotPath != "/api/v1/bridge/envelopes" || gotSecret != "sec" {
		t.Fatalf("requête : %s / %q", gotPath, gotSecret)
	}
	if gotBody["event_id"] != "$1" || gotBody["recipient_device_id"] != "dev-1" || gotBody["text"] != "salut" {
		t.Fatalf("corps : %+v", gotBody)
	}
}

func TestDelivererReportsServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()
	d, _ := NewDeliverer(srv.URL, "sec", "dev-1", srv.Client())
	if err := d.Deliver(context.Background(), Message{EventID: "$1", Text: "salut"}); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("erreur attendue, got %v", err)
	}
}

func TestDelivererRequiresConfig(t *testing.T) {
	if _, err := NewDeliverer("", "sec", "dev-1", nil); err == nil {
		t.Fatal("webhook vide : erreur attendue")
	}
	if _, err := NewDeliverer("https://x", "", "dev-1", nil); err == nil {
		t.Fatal("secret vide : erreur attendue")
	}
	if _, err := NewDeliverer("https://x", "sec", "", nil); err == nil {
		t.Fatal("appareil vide : erreur attendue")
	}
}
