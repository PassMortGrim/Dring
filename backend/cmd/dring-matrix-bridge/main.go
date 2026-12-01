// Commande dring-matrix-bridge : pont v1 Dring <-> Matrix, utilisable
// seul (compose) ou derri\u00e8re le backend. Voir docs/interop-matrix.md.
//
// Environnement :
//
//	DRING_MATRIX_HOMESERVER (requis) : https://matrix.exemple.fr
//	DRING_MATRIX_TOKEN (requis) : jeton d'acc\u00e8s du bot de pont
//	DRING_MATRIX_ROOM : salle de repli (un fil Dring nomme sinon sa
//	  propre salle via dev.dring.thread)
//	DRING_BRIDGE_ADDR : \u00e9coute HTTP locale (d\u00e9faut :8081)
//
// Endpoints locaux :
//
//	POST /bridge/out : {"thread","sender","text"} ou
//	  {"thread","sender","text","media":{"name","mime","data"}} o\u00f9 data
//	  est le m\u00e9dia en base64 (8 Mio max) -> salle Matrix
//	GET  /bridge/health : \u00e9tat du pont
//
// Les messages Matrix entrants (texte et m\u00e9dias) sont livr\u00e9s au
// serveur Dring via le webhook secret partag\u00e9, m\u00e9dia t\u00e9l\u00e9charg\u00e9 et
// joint \u00e0 l'enveloppe.
package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/PassMortGrim/Dring/backend/internal/bridge/matrix"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	homeserver := env("DRING_MATRIX_HOMESERVER", "")
	token := env("DRING_MATRIX_TOKEN", "")
	defaultRoom := env("DRING_MATRIX_ROOM", "")
	addr := env("DRING_BRIDGE_ADDR", ":8081")
	if homeserver == "" || token == "" {
		log.Fatal("DRING_MATRIX_HOMESERVER et DRING_MATRIX_TOKEN requis")
	}

	client, err := matrix.NewClient(homeserver, token, http.DefaultClient)
	if err != nil {
		log.Fatalf("client matrix : %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	self, err := client.Whoami(ctx)
	if err != nil {
		log.Fatalf("whoami : %v", err)
	}
	log.Printf("pont Matrix v1 (m\u00e9dias) : %s sur %s", self, homeserver)
	if defaultRoom != "" {
		if err := client.Join(ctx, defaultRoom); err != nil {
			log.Printf("jonction de %s impossible : %v", defaultRoom, err)
		}
	}

	// Livraison des entrants vers le serveur Dring (webhook secret
	// partag\u00e9) ; sans configuration, v0 journalise seulement.
	var deliverer *matrix.Deliverer
	webhookURL := env("DRING_BRIDGE_WEBHOOK_URL", "")
	webhookSecret := env("DRING_BRIDGE_WEBHOOK_SECRET", "")
	recipientDevice := env("DRING_BRIDGE_DEVICE_ID", "")
	if webhookURL != "" && webhookSecret != "" && recipientDevice != "" {
		d, err := matrix.NewDeliverer(webhookURL, webhookSecret, recipientDevice, http.DefaultClient)
		if err != nil {
			log.Fatalf("livreur webhook : %v", err)
		}
		deliverer = d
		log.Printf("mode entrant : webhook serveur branch\u00e9 (appareil %s)", recipientDevice)
	} else {
		log.Printf("mode entrant : journalisation seule (DRING_BRIDGE_WEBHOOK_URL/SECRET/DEVICE_ID vides)")
	}

	inbound := func(m matrix.Message) {
		// M\u00e9dia entrant : t\u00e9l\u00e9chargement depuis mxc:// avant livraison
		// (\u00e9chec journalis\u00e9, l'enveloppe part quand m\u00eame avec les
		// m\u00e9tadonn\u00e9es pour trace).
		if m.Media != nil && m.Media.Mxc != "" && len(m.Media.Data) == 0 {
			dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			data, err := client.DownloadMedia(dctx, m.Media.Mxc)
			cancel()
			if err != nil {
				log.Printf("[m\u00e9dia] t\u00e9l\u00e9chargement impossible : %v", err)
			} else {
				m.Media.Data = data
				m.Media.Size = int64(len(data))
				log.Printf("[m\u00e9dia] %s (%d octets, %s)", m.Media.Name, len(data), m.Media.MimeType)
			}
		}
		if deliverer != nil {
			dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := deliverer.Deliver(dctx, m); err != nil {
				log.Printf("[webhook] \u00e9chec : %v", err)
			}
		}
		if m.Media != nil {
			log.Printf("[re\u00e7u] salle=%s auteur=%s : m\u00e9dia %s (%s)", m.Thread, m.Sender, m.Media.Name, m.Text)
		} else {
			log.Printf("[re\u00e7u] salle=%s auteur=%s : %s", m.Thread, m.Sender, m.Text)
		}
	}
	bridge := matrix.NewBridge(client, self, defaultRoom, inbound)

	// Position /sync partag\u00e9e (expos\u00e9e par /bridge/health).
	var sinceMu sync.Mutex
	since := ""

	// Boucle /sync r\u00e9siliente : reprise apr\u00e8s erreur, position conserv\u00e9e.
	go func() {
		for {
			sinceMu.Lock()
			pos := since
			sinceMu.Unlock()
			next, err := bridge.Run(ctx, pos, 30000)
			sinceMu.Lock()
			since = next
			sinceMu.Unlock()
			if ctx.Err() != nil {
				return
			}
			log.Printf("sync interrompue (%v), reprise dans 3 s", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()

	http.HandleFunc("/bridge/health", func(w http.ResponseWriter, r *http.Request) {
		sinceMu.Lock()
		pos := since
		sinceMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"self": self, "room": defaultRoom, "since": pos})
	})
	http.HandleFunc("/bridge/out", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// 16 Mio : marge pour un m\u00e9dia de 8 Mio encod\u00e9 en base64 (~11 Mio).
		var in struct {
			Thread string `json:"thread"`
			Sender string `json:"sender"`
			Text   string `json:"text"`
			Media  *struct {
				Name string `json:"name"`
				Mime string `json:"mime"`
				Data []byte `json:"data"`
			}
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&in); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var eventID string
		var ferr error
		switch {
		case in.Media != nil:
			if strings.TrimSpace(in.Media.Name) == "" || strings.TrimSpace(in.Media.Mime) == "" || len(in.Media.Data) == 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			eventID, ferr = bridge.ForwardMedia(r.Context(),
				matrix.Message{Thread: in.Thread, Sender: in.Sender, Text: in.Text,
					Media: &matrix.MediaContent{Name: in.Media.Name, MimeType: in.Media.Mime}},
				in.Media.Data)
		case strings.TrimSpace(in.Text) != "":
			eventID, ferr = bridge.Forward(r.Context(), matrix.Message{Thread: in.Thread, Sender: in.Sender, Text: in.Text})
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if ferr != nil {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": ferr.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": eventID})
	})

	log.Printf("\u00e9coute %s (POST /bridge/out, GET /bridge/health)", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
