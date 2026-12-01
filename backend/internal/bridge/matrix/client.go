// Package matrix implémente le pont v0 entre Dring et Matrix : un
// client minimal de l'API client-serveur (whoami, join, send, sync) et
// la correspondance messages Dring <-> événements m.room.message.
//
// V0 : texte uniquement, une salle Matrix par fil Dring ; médias,
// réactions et E2EE Matrix (pont non chiffré, comme tout pont simple)
// restent à faire. L'identité Dring voyage dans les champs
// dev.dring.thread et dev.dring.sender du contenu : le fil et l'auteur
// Dring survivent au passage par Matrix sans dépendre des MXID.
package matrix

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// Champs du contenu Matrix réservés au pont.
const (
	ThreadKey = "dev.dring.thread"
	SenderKey = "dev.dring.sender"
)

// HTTP isole le transport (client réel ou serveur de test httptest).
type HTTP interface {
	Do(req *http.Request) (*http.Response, error)
}

// Client minimal de l'API client-serveur Matrix (spec v1.11).
type Client struct {
	homeserver string // sans slash final
	token      string
	self       string // MXID confirmé par Whoami
	http       HTTP
	txn        atomic.Uint64
}

// NewClient prépare un client ; le transport hc est injectable pour les
// tests. Aucun secret en dur : le jeton vient de l'environnement.
func NewClient(homeserver, token string, hc HTTP) (*Client, error) {
	hs := strings.TrimSuffix(homeserver, "/")
	if hs == "" || token == "" {
		return nil, fmt.Errorf("matrix: homeserver ou jeton vide")
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{homeserver: hs, token: token, http: hc}, nil
}

// Whoami vérifie le jeton et renvoie le MXID associé.
func (c *Client) Whoami(ctx context.Context) (string, error) {
	var out struct {
		UserID string `json:"user_id"`
	}
	if err := c.do(ctx, http.MethodGet, "/_matrix/client/v3/account/whoami", nil, &out); err != nil {
		return "", err
	}
	if out.UserID == "" {
		return "", fmt.Errorf("matrix: whoami sans user_id")
	}
	c.self = out.UserID
	return out.UserID, nil
}

// Self renvoie le MXID confirmé (chaîne vide avant Whoami).
func (c *Client) Self() string { return c.self }

// Join rejoint une salle par identifiant (!...) ou alias (#...).
func (c *Client) Join(ctx context.Context, room string) error {
	path := "/_matrix/client/v3/join/" + url.PathEscape(room)
	return c.do(ctx, http.MethodPost, path, map[string]any{}, nil)
}

// SendText met un m.room.message de type m.text dans la salle ; le
// txn id rend l'envoi idempotent : une reprise ne crée pas de doublon,
// le homeserver renvoie le même event_id.
func (c *Client) SendText(ctx context.Context, roomID, body string, extra map[string]any) (string, error) {
	if strings.TrimSpace(body) == "" {
		return "", fmt.Errorf("matrix: corps vide")
	}
	content := map[string]any{"msgtype": "m.text", "body": body}
	for k, v := range extra {
		content[k] = v
	}
	txn := fmt.Sprintf("dring-%d-%d", time.Now().UnixMilli(), c.txn.Add(1))
	path := "/_matrix/client/v3/rooms/" + url.PathEscape(roomID) +
		"/send/m.room.message/" + url.PathEscape(txn)
	var out struct {
		EventID string `json:"event_id"`
	}
	if err := c.do(ctx, http.MethodPut, path, content, &out); err != nil {
		return "", err
	}
	return out.EventID, nil
}

// Event est la tranche d'événement utile au pont.
type Event struct {
	EventID        string         `json:"event_id"`
	Sender         string         `json:"sender"`
	Type           string         `json:"type"`
	OriginServerTS int64          `json:"origin_server_ts"`
	Content        map[string]any `json:"content"`
}

// JoinedRoom est l'entrée d'une salle dans /sync.
type JoinedRoom struct {
	Timeline Timeline `json:"timeline"`
}

// Timeline est la fenêtre d'événements d'une salle.
type Timeline struct {
	Events []Event `json:"events"`
}

// Sync est la tranche de réponse /sync utile au pont.
type Sync struct {
	NextBatch string                `json:"next_batch"`
	Rooms     map[string]JoinedRoom `json:"rooms"`
}

// Sync récupère les nouveaux événements ; since = position précédente
// (next_batch), timeoutMS = long-poll (0 = retour immédiat, utile aux
// tests et aux sondes).
func (c *Client) Sync(ctx context.Context, since string, timeoutMS int) (*Sync, error) {
	path := fmt.Sprintf("/_matrix/client/v3/sync?timeout=%d", timeoutMS)
	if since != "" {
		path += "&since=" + url.QueryEscape(since)
	}
	var out Sync
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// do exécute une requête API et décode la réponse ; les erreurs HTTP
// Matrix (errcode/error) sont reportées telles quelles.
func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.homeserver+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var herr struct {
			Code    string `json:"errcode"`
			Message string `json:"error"`
		}
		_ = json.Unmarshal(data, &herr)
		return fmt.Errorf("matrix: %s %s: HTTP %d %s %s", method, path, resp.StatusCode, herr.Code, herr.Message)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Message est le pivot Dring <-> Matrix (v0 : texte, fil, auteur).
type Message struct {
	EventID string // event_id Matrix (déduplication bout en bout)
	Thread  string // fil Dring (salle Matrix par défaut)
	Sender  string // identité Dring de l'auteur (pseudonyme)
	Text    string
	SentAt  time.Time
}

// DringContent construit le contenu Matrix d'un message Dring.
func DringContent(m Message) map[string]any {
	return map[string]any{
		"msgtype":  "m.text",
		"body":     m.Text,
		ThreadKey: m.Thread,
		SenderKey: m.Sender,
	}
}

// FromEvent convertit un événement Matrix en message Dring ; ok=false
// pour ce que le pont v0 ignore : non-messages, types non textuels,
// échos locaux (nos propres envois), corps vides.
func FromEvent(roomID string, ev Event, self string) (Message, bool) {
	if ev.Type != "m.room.message" || ev.Sender == "" || ev.Sender == self {
		return Message{}, false
	}
	if ev.Content == nil || ev.Content["msgtype"] != "m.text" {
		return Message{}, false
	}
	body, _ := ev.Content["body"].(string)
	if strings.TrimSpace(body) == "" {
		return Message{}, false
	}
	m := Message{EventID: ev.EventID, Thread: roomID, Sender: ev.Sender, Text: body}
	if ev.OriginServerTS > 0 {
		m.SentAt = time.UnixMilli(ev.OriginServerTS).UTC()
	}
	// Pont Dring distant : identité et fil réels dans les champs dédiés.
	if s, ok := ev.Content[SenderKey].(string); ok && s != "" {
		m.Sender = s
	}
	if t, ok := ev.Content[ThreadKey].(string); ok && t != "" {
		m.Thread = t
	}
	return m, true
}
