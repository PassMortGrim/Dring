package matrix

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeHS simule un homeserver Matrix minimal (whoami, join, send, sync).
type fakeHS struct {
	mu     sync.Mutex
	whoami int
	syncs  int
	fail   int // prochains /sync en erreur HTTP 500
	txns   map[string]bool
	sends  []sentMessage
	events []Event
}

type sentMessage struct {
	Room    string
	Txn     string
	Content map[string]any
}

func (f *fakeHS) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/account/whoami", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.whoami++
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer jeton" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"errcode": "M_UNKNOWN_TOKEN", "error": "Invalid token"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"user_id": "@dring-bridge:matrix.exemple.fr"})
	})
	mux.HandleFunc("/_matrix/client/v3/join/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"room_id": "!salle:matrix.exemple.fr"})
	})
	mux.HandleFunc("/_matrix/client/v3/rooms/", func(w http.ResponseWriter, r *http.Request) {
		// PUT /_matrix/client/v3/rooms/<room>/send/m.room.message/<txn>
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/_matrix/client/v3/rooms/"), "/")
		if len(parts) != 4 || parts[1] != "send" || parts[2] != "m.room.message" || r.Method != http.MethodPut {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var content map[string]any
		_ = json.NewDecoder(r.Body).Decode(&content)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.txns == nil {
			f.txns = map[string]bool{}
		}
		if f.txns[parts[3]] {
			// Dédup homeserver : même txn -> même event_id.
			_ = json.NewEncoder(w).Encode(map[string]string{"event_id": "$deja-vu"})
			return
		}
		f.txns[parts[3]] = true
		f.sends = append(f.sends, sentMessage{Room: parts[0], Txn: parts[3], Content: content})
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": fmt.Sprintf("$ev-%d", len(f.sends))})
	})
	mux.HandleFunc("/_matrix/client/v3/sync", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.syncs++
		if f.fail > 0 {
			f.fail--
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"errcode": "M_UNKNOWN", "error": "boom"})
			return
		}
		events := f.events
		f.events = nil // servi une fois, comme un vrai delta
		_ = json.NewEncoder(w).Encode(map[string]any{
			"next_batch": fmt.Sprintf("s%d", f.syncs),
			"rooms": map[string]any{
				"!salle:matrix.exemple.fr": map[string]any{"timeline": map[string]any{"events": events}},
			},
		})
	})
	return mux
}

// newTest prépare un client branché sur un homeserver simulé.
func newTest(t *testing.T, token string) (*Client, *fakeHS) {
	t.Helper()
	hs := &fakeHS{}
	srv := httptest.NewServer(hs.handler())
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, token, srv.Client())
	if err != nil {
		t.Fatalf("client : %v", err)
	}
	return c, hs
}

func TestWhoamiConfirmsToken(t *testing.T) {
	c, hs := newTest(t, "jeton")
	self, err := c.Whoami(context.Background())
	if err != nil || self != "@dring-bridge:matrix.exemple.fr" {
		t.Fatalf("whoami : %v / %q", err, self)
	}
	if c.Self() != self {
		t.Fatalf("self non mémorisé : %q", c.Self())
	}
	if hs.whoami != 1 {
		t.Fatalf("whoami appelé %d fois", hs.whoami)
	}
}

func TestWhoamiRejectsBadToken(t *testing.T) {
	c, _ := newTest(t, "mauvais-jeton")
	_, err := c.Whoami(context.Background())
	if err == nil || !strings.Contains(err.Error(), "M_UNKNOWN_TOKEN") {
		t.Fatalf("erreur M_UNKNOWN_TOKEN attendue, got %v", err)
	}
}

func TestSendTextUsesTxnAndBody(t *testing.T) {
	c, hs := newTest(t, "jeton")
	ctx := context.Background()
	id1, err := c.SendText(ctx, "!salle:matrix.exemple.fr", "bonjour", nil)
	if err != nil || id1 != "$ev-1" {
		t.Fatalf("envoi 1 : %v / %q", err, id1)
	}
	id2, err := c.SendText(ctx, "!salle:matrix.exemple.fr", "rebonjour", nil)
	if err != nil || id2 == id1 {
		t.Fatalf("envoi 2 : %v / %q (txn non unique ?)", err, id2)
	}
	if len(hs.sends) != 2 || hs.sends[0].Txn == hs.sends[1].Txn {
		t.Fatalf("txns : %+v", hs.sends)
	}
	if hs.sends[0].Content["msgtype"] != "m.text" || hs.sends[0].Content["body"] != "bonjour" {
		t.Fatalf("contenu : %v", hs.sends[0].Content)
	}
}

func TestFromEventFiltersAndMaps(t *testing.T) {
	self := "@dring-bridge:matrix.exemple.fr"
	cases := []struct {
		name string
		ev   Event
		ok   bool
		want Message
	}{
		{
			name: "message distant",
			ev: Event{EventID: "$1", Sender: "@bene:hs", Type: "m.room.message",
				Content: map[string]any{"msgtype": "m.text", "body": "salut"}},
			ok:   true,
			want: Message{Thread: "!salle:hs", Sender: "@bene:hs", Text: "salut"},
		},
		{
			name: "identité dring restaurée",
			ev: Event{EventID: "$2", Sender: "@pont-distant:hs", Type: "m.room.message",
				Content: map[string]any{"msgtype": "m.text", "body": "coucou",
					SenderKey: "bene", ThreadKey: "fil-42"}},
			ok:   true,
			want: Message{Thread: "fil-42", Sender: "bene", Text: "coucou"},
		},
		{name: "écho local", ev: Event{Sender: self, Type: "m.room.message",
			Content: map[string]any{"msgtype": "m.text", "body": "moi"}}, ok: false},
		{name: "image ignorée", ev: Event{Sender: "@bene:hs", Type: "m.room.message",
			Content: map[string]any{"msgtype": "m.image", "body": "img"}}, ok: false},
		{name: "corps vide", ev: Event{Sender: "@bene:hs", Type: "m.room.message",
			Content: map[string]any{"msgtype": "m.text", "body": "   "}}, ok: false},
		{name: "pas un message", ev: Event{Sender: "@bene:hs", Type: "m.room.member",
			Content: map[string]any{"membership": "join"}}, ok: false},
	}
	for _, tc := range cases {
		got, ok := FromEvent("!salle:hs", tc.ev, self)
		if ok != tc.ok {
			t.Fatalf("%s : ok=%v, attendu %v", tc.name, ok, tc.ok)
		}
		if ok && (got.Thread != tc.want.Thread || got.Sender != tc.want.Sender || got.Text != tc.want.Text) {
			t.Fatalf("%s : %+v, attendu %+v", tc.name, got, tc.want)
		}
	}
}

func TestBridgeDedupAndDeliver(t *testing.T) {
	var got []Message
	b := NewBridge(nil, "@dring-bridge:matrix.exemple.fr", "", func(m Message) { got = append(got, m) })
	ev := Event{EventID: "$1", Sender: "@bene:hs", Type: "m.room.message",
		Content: map[string]any{"msgtype": "m.text", "body": "salut"}}
	b.deliver("!salle:hs", ev)
	b.deliver("!salle:hs", ev) // même event_id : ignoré
	b.deliver("!salle:hs", Event{Sender: "@bene:hs", Type: "m.room.member",
		Content: map[string]any{"membership": "join"}})
	if len(got) != 1 || got[0].Text != "salut" {
		t.Fatalf("reçu : %+v", got)
	}
}

func TestForwardRoutesToThreadRoom(t *testing.T) {
	c, hs := newTest(t, "jeton")
	b := NewBridge(c, "@dring-bridge:matrix.exemple.fr", "!defaut:hs", nil)
	ctx := context.Background()
	if _, err := b.Forward(ctx, Message{Thread: "!salle:matrix.exemple.fr", Sender: "bene", Text: "vers le fil"}); err != nil {
		t.Fatalf("forward : %v", err)
	}
	if _, err := b.Forward(ctx, Message{Sender: "bene", Text: "vers la salle par défaut"}); err != nil {
		t.Fatalf("forward défaut : %v", err)
	}
	if len(hs.sends) != 2 {
		t.Fatalf("envois : %+v", hs.sends)
	}
	if hs.sends[0].Room != "!salle:matrix.exemple.fr" ||
		hs.sends[0].Content[ThreadKey] != "!salle:matrix.exemple.fr" ||
		hs.sends[0].Content[SenderKey] != "bene" {
		t.Fatalf("salle du fil : %+v", hs.sends[0])
	}
	if hs.sends[1].Room != "!defaut:hs" {
		t.Fatalf("salle par défaut : %+v", hs.sends[1])
	}
}

func TestSyncParsesTimeline(t *testing.T) {
	c, hs := newTest(t, "jeton")
	hs.events = []Event{
		{EventID: "$1", Sender: "@bene:hs", Type: "m.room.message", OriginServerTS: 1764547200000,
			Content: map[string]any{"msgtype": "m.text", "body": "salut"}},
		{EventID: "$2", Sender: "@bene:hs", Type: "m.room.message",
			Content: map[string]any{"msgtype": "m.image", "body": "img"}},
	}
	out, err := c.Sync(context.Background(), "", 0)
	if err != nil {
		t.Fatalf("sync : %v", err)
	}
	if out.NextBatch != "s1" {
		t.Fatalf("next_batch : %q", out.NextBatch)
	}
	room, ok := out.Rooms["!salle:matrix.exemple.fr"]
	if !ok || len(room.Timeline.Events) != 2 {
		t.Fatalf("timeline : %+v", out.Rooms)
	}
	msg, ok := FromEvent("!salle:matrix.exemple.fr", room.Timeline.Events[0], c.Self())
	if !ok || msg.Text != "salut" || msg.SentAt.IsZero() {
		t.Fatalf("message : %+v ok=%v", msg, ok)
	}
	if _, ok := FromEvent("!salle:matrix.exemple.fr", room.Timeline.Events[1], c.Self()); ok {
		t.Fatal("m.image devrait être ignoré")
	}
}

func TestRunStopsOnCancelAndReportsErrors(t *testing.T) {
	c, hs := newTest(t, "jeton")
	b := NewBridge(c, "@dring-bridge:matrix.exemple.fr", "", nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.Run(ctx, "s0", 0); err == nil {
		t.Fatal("contexte annulé : Run devait retourner une erreur")
	}

	hs.fail = 1
	if _, err := b.Run(context.Background(), "s0", 0); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("erreur transport attendue, got %v", err)
	}
}

func TestJoinPostsToHomeserver(t *testing.T) {
	c, _ := newTest(t, "jeton")
	if err := c.Join(context.Background(), "#dring:matrix.exemple.fr"); err != nil {
		t.Fatalf("join : %v", err)
	}
}
