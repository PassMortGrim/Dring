// Package matrix implémente le pont entre Dring et Matrix : un client
// minimal de l'API client-serveur (whoami, join, send, sync, médias) et
// la correspondance messages Dring <-> événements m.room.message.
//
// V1 : texte ET médias (m.image/m.file/m.audio/m.video) : upload vers
// mxc:// pour les sortants, téléchargement borné (8 Mio) pour les
// entrants ; les octets transitent ensuite par le chunking E2EE du
// moteur côté client Dring. Une salle Matrix par fil Dring. E2EE Matrix
// et réactions restent à faire (pont non chiffré, comme tout pont
// simple). L'identité Dring voyage dans les champs dev.dring.thread et
// dev.dring.sender du contenu : le fil et l'auteur Dring survivent au
// passage par Matrix sans dépendre des MXID.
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

// MaxMediaBytes borne la taille d'un média transitant par le pont
// (aligné sur MAX_FILE_BYTES du moteur : 8 Mio).
const MaxMediaBytes = 8 << 20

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
	return c.sendEvent(ctx, roomID, content)
}

// SendMedia téléverse le contenu (mxc://) puis dépose l'événement
// m.image/m.audio/m.video/m.file correspondant (info mimetype/size).
func (c *Client) SendMedia(ctx context.Context, roomID string, m Message, data []byte) (string, error) {
	if m.Media == nil {
		return "", fmt.Errorf("matrix: pas de média dans le message")
	}
	if len(data) == 0 || len(data) > MaxMediaBytes {
		return "", fmt.Errorf("matrix: média de %d octets, borné à %d", len(data), MaxMediaBytes)
	}
	if strings.TrimSpace(m.Media.Name) == "" {
		return "", fmt.Errorf("matrix: nom de fichier manquant")
	}
	q := url.Values{}
	q.Set("filename", m.Media.Name)
	raw, err := c.doRaw(ctx, http.MethodPut, "/_matrix/media/v3/upload?"+q.Encode(), m.Media.MimeType, data, 1<<20)
	if err != nil {
		return "", err
	}
	var up struct {
		ContentURI string `json:"content_uri"`
	}
	if err := json.Unmarshal(raw, &up); err != nil || !strings.HasPrefix(up.ContentURI, "mxc://") {
		return "", fmt.Errorf("matrix: upload sans content_uri")
	}
	msgtype := "m.file"
	switch {
	case strings.HasPrefix(m.Media.MimeType, "image/"):
		msgtype = "m.image"
	case strings.HasPrefix(m.Media.MimeType, "audio/"):
		msgtype = "m.audio"
	case strings.HasPrefix(m.Media.MimeType, "video/"):
		msgtype = "m.video"
	}
	content := map[string]any{
		"msgtype":  msgtype,
		"body":     m.Media.Name,
		"url":      up.ContentURI,
		"info":     map[string]any{"mimetype": m.Media.MimeType, "size": len(data)},
		ThreadKey:  m.Thread,
		SenderKey:  m.Sender,
	}
	return c.sendEvent(ctx, roomID, content)
}

// DownloadMedia télécharge un média depuis son URI mxc://, borné à
// MaxMediaBytes (le pont ne relaie rien de plus gros).
func (c *Client) DownloadMedia(ctx context.Context, mxc string) ([]byte, error) {
	rest := strings.TrimPrefix(mxc, "mxc://")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, fmt.Errorf("matrix: mxc invalide : %q", mxc)
	}
	path := "/_matrix/media/v3/download/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1])
	data, err := c.doRaw(ctx, http.MethodGet, path, "", nil, MaxMediaBytes+1)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("matrix: média vide")
	}
	if len(data) > MaxMediaBytes {
		return nil, fmt.Errorf("matrix: média de %d octets, borné à %d", len(data), MaxMediaBytes)
	}
	return data, nil
}

// sendEvent dépose un m.room.message (texte ou média) avec txn id
// idempotent.
func (c *Client) sendEvent(ctx context.Context, roomID string, content map[string]any) (string, error) {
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
	var raw []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = encoded
	}
	data, err := c.doRaw(ctx, method, path, "application/json", raw, 4<<20)
	if err != nil {
		return err
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// doRaw exécute une requête et renvoie les octets bruts de la réponse
// (corps JSON ou média), bornés à limit octets.
func (c *Client) doRaw(ctx context.Context, method, path, contentType string, body []byte, limit int64) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.homeserver+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var herr struct {
			Code    string `json:"errcode"`
			Message string `json:"error"`
		}
		_ = json.Unmarshal(data, &herr)
		return nil, fmt.Errorf("matrix: %s %s: HTTP %d %s %s", method, path, resp.StatusCode, herr.Code, herr.Message)
	}
	return data, nil
}

// MediaContent décrit un média Matrix attaché à un message : métadonnées
// côté entrant (mxc à télécharger), octets une fois téléchargés (base64
// en JSON vers le serveur Dring, bornés à MaxMediaBytes).
type MediaContent struct {
	MimeType string `json:"mime"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Mxc      string `json:"mxc,omitempty"`
	Data     []byte `json:"data,omitempty"`
}

// Message est le pivot Dring <-> Matrix (texte ou média, fil, auteur).
type Message struct {
	EventID string        // event_id Matrix (déduplication bout en bout)
	Thread  string        // fil Dring (salle Matrix par défaut)
	Sender  string        // identité Dring de l'auteur (pseudonyme)
	Text    string        // corps texte (légende du média le cas échéant)
	Media   *MediaContent // nil pour un message texte
	SentAt  time.Time
}

// DringContent construit le contenu Matrix d'un message Dring (texte).
func DringContent(m Message) map[string]any {
	return map[string]any{
		"msgtype":  "m.text",
		"body":     m.Text,
		ThreadKey: m.Thread,
		SenderKey: m.Sender,
	}
}

// FromEvent convertit un événement Matrix en message Dring ; ok=false
// pour ce que le pont ignore : non-messages, types non pris en charge
// (réactions...), échos locaux (nos propres envois), contenus vides.
func FromEvent(roomID string, ev Event, self string) (Message, bool) {
	if ev.Type != "m.room.message" || ev.Sender == "" || ev.Sender == self {
		return Message{}, false
	}
	if ev.Content == nil {
		return Message{}, false
	}
	msgtype, _ := ev.Content["msgtype"].(string)
	body, _ := ev.Content["body"].(string)
	m := Message{EventID: ev.EventID, Thread: roomID, Sender: ev.Sender, Text: body}
	switch msgtype {
	case "m.text":
		if strings.TrimSpace(body) == "" {
			return Message{}, false
		}
	case "m.image", "m.file", "m.audio", "m.video":
		murl, _ := ev.Content["url"].(string)
		if !strings.HasPrefix(murl, "mxc://") {
			return Message{}, false
		}
		media := &MediaContent{Name: body, Mxc: murl}
		if info, ok := ev.Content["info"].(map[string]any); ok {
			media.MimeType, _ = info["mimetype"].(string)
			if size, ok := info["size"].(float64); ok && size > 0 {
				media.Size = int64(size)
			}
		}
		m.Media = media
	default:
		return Message{}, false
	}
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
