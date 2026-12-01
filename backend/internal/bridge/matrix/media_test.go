package matrix

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFromEventMedia(t *testing.T) {
	self := "@pont:matrix.example"
	base := Message{EventID: "$e1", Thread: "!room", Sender: "@alice:matrix.example"}

	// m.image avec url + info : média extrait.
	m, ok := FromEvent("!room", Event{
		EventID: "$e1", Sender: "@alice:matrix.example", Type: "m.room.message",
		Content: map[string]any{
			"msgtype": "m.image",
			"body":    "photo.jpg",
			"url":     "mxc://matrix.example/abc123",
			"info":    map[string]any{"mimetype": "image/jpeg", "size": float64(1234)},
		},
	}, self)
	if !ok {
		t.Fatal("m.image ignoré")
	}
	if m.Media == nil || m.Media.Mxc != "mxc://matrix.example/abc123" ||
		m.Media.Name != "photo.jpg" || m.Media.MimeType != "image/jpeg" || m.Media.Size != 1234 {
		t.Fatalf("média mal extrait : %+v", m.Media)
	}
	base.EventID = m.EventID

	// Média sans mxc : ignoré.
	if _, ok := FromEvent("!room", Event{
		EventID: "$e2", Sender: "@alice:matrix.example", Type: "m.room.message",
		Content: map[string]any{"msgtype": "m.file", "body": "f.pdf"},
	}, self); ok {
		t.Fatal("média sans mxc accepté")
	}

	// m.audio et m.video acceptés, réactions ignorées.
	for _, mt := range []string{"m.audio", "m.video"} {
		if _, ok := FromEvent("!room", Event{
			EventID: "$e3", Sender: "@alice:matrix.example", Type: "m.room.message",
			Content: map[string]any{"msgtype": mt, "body": "x", "url": "mxc://h/id"},
		}, self); !ok {
			t.Fatalf("%s ignoré", mt)
		}
	}
	if _, ok := FromEvent("!room", Event{
		EventID: "$e4", Sender: "@alice:matrix.example", Type: "m.reaction",
		Content: map[string]any{},
	}, self); ok {
		t.Fatal("m.reaction accepté")
	}
}

func TestSendMediaAndDownload(t *testing.T) {
	var gotUpload struct {
		contentType string
		filename    string
		body        []byte
	}
	var gotEvent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/_matrix/media/v3/upload"):
			gotUpload.contentType = r.Header.Get("Content-Type")
			gotUpload.filename = r.URL.Query().Get("filename")
			gotUpload.body = readAllBody(r)
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(map[string]string{"content_uri": "mxc://matrix.example/xyz"})
		case strings.Contains(r.URL.Path, "/send/m.room.message/"):
			_ = json.NewDecoder(r.Body).Decode(&gotEvent)
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(map[string]string{"event_id": "$m1"})
		case strings.HasPrefix(r.URL.Path, "/_matrix/media/v3/download/"):
			w.WriteHeader(200)
			_, _ = w.Write([]byte("octets du média"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL, "jeton", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("contenu image de test")
	m := Message{Thread: "!room", Sender: "alice", Media: &MediaContent{Name: "photo.jpg", MimeType: "image/jpeg"}}
	eventID, err := client.SendMedia(context.Background(), "!room", m, data)
	if err != nil || eventID != "$m1" {
		t.Fatalf("SendMedia : %v, eventID=%q", err, eventID)
	}
	if gotUpload.contentType != "image/jpeg" || gotUpload.filename != "photo.jpg" || string(gotUpload.body) != string(data) {
		t.Fatalf("upload inattendu : %+v", gotUpload)
	}
	if gotEvent["msgtype"] != "m.image" || gotEvent["url"] != "mxc://matrix.example/xyz" {
		t.Fatalf("événement média inattendu : %+v", gotEvent)
	}
	info, _ := gotEvent["info"].(map[string]any)
	if info["mimetype"] != "image/jpeg" || info["size"] != float64(len(data)) {
		t.Fatalf("info média inattendue : %+v", info)
	}

	// Téléchargement borné.
	got, err := client.DownloadMedia(context.Background(), "mxc://matrix.example/xyz")
	if err != nil || string(got) != "octets du média" {
		t.Fatalf("DownloadMedia : %v, %q", err, string(got))
	}
	if _, err := client.DownloadMedia(context.Background(), "pas-un-mxc"); err == nil {
		t.Fatal("mxc invalide accepté")
	}
	// Média trop gros refusé côté client, sans appel réseau.
	gros := make([]byte, MaxMediaBytes+1)
	if _, err := client.SendMedia(context.Background(), "!room", m, gros); err == nil {
		t.Fatal("média trop gros accepté")
	}
}

func TestDelivererWithMedia(t *testing.T) {
	var gotBody []byte
	var gotSecret string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody = readAllBody(r)
		gotSecret = r.Header.Get("X-Dring-Bridge-Secret")
		w.WriteHeader(201)
	}))
	defer srv.Close()
	d, err := NewDeliverer(srv.URL+"/api/v1/bridge/envelopes", "sec", "dev-1", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	m := Message{
		EventID: "$m1", Thread: "!room", Sender: "alice", Text: "une photo",
		Media: &MediaContent{MimeType: "image/png", Name: " capture.png ", Size: 4, Data: []byte("PNG!") },
	}
	if err := d.Deliver(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if gotSecret != "sec" {
		t.Fatalf("secret manquant : %q", gotSecret)
	}
	var env struct {
		EventID string        `json:"event_id"`
		Text    string        `json:"text"`
		Media   *MediaContent `json:"media"`
	}
	if err := json.Unmarshal(gotBody, &env); err != nil {
		t.Fatal(err)
	}
	if env.EventID != "$m1" || env.Text != "une photo" || env.Media == nil {
		t.Fatalf("enveloppe inattendue : %+v", env)
	}
	if string(env.Media.Data) != "PNG!" {
		t.Fatalf("média non transmis (base64 attendu) : %q", env.Media.Data)
	}
}

func readAllBody(r *http.Request) []byte {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 1024)
	for {
		n, err := r.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return buf
}
