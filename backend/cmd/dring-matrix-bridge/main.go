// Commande dring-matrix-bridge : pont v0 Dring <-> Matrix, utilisable
// seul (compose) ou derrière le backend. Voir docs/interop-matrix.md.
//
// Environnement :
//
//	DRING_MATRIX_HOMESERVER (requis) : https://matrix.exemple.fr
//	DRING_MATRIX_TOKEN (requis) : jeton d'accès du bot de pont
//	DRING_MATRIX_ROOM : salle de repli (un fil Dring nomme sinon sa
//	  propre salle via dev.dring.thread)
//	DRING_BRIDGE_ADDR : écoute HTTP locale (défaut :8081)
//
// Endpoints locaux v0 :
//
//	POST /bridge/out : {"thread","sender","text"} -> salle Matrix
//	GET  /bridge/health : état du pont
//
// Les messages Matrix entrants sont journalisés (v0) ; le branchement
// au serveur Dring (webhook entrant) suivra avec l'intégration.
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
	log.Printf("pont Matrix v0 : %s sur %s", self, homeserver)
	if defaultRoom != "" {
		if err := client.Join(ctx, defaultRoom); err != nil {
			log.Printf("jonction de %s impossible : %v", defaultRoom, err)
		}
	}

	// Livraison des entrants vers le serveur Dring (webhook secret
	// partagé) ; sans configuration, v0 journalise seulement.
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
		log.Printf("mode entrant : webhook serveur branché (appareil %s)", recipientDevice)
	} else {
		log.Printf("mode entrant : journalisation seule (DRING_BRIDGE_WEBHOOK_URL/SECRET/DEVICE_ID vides)")
	}

	inbound := func(m matrix.Message) {
		if deliverer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := deliverer.Deliver(ctx, m); err != nil {
				log.Printf("[webhook] échec : %v", err)
			}
		}
		log.Printf("[reçu] salle=%s auteur=%s : %s", m.Thread, m.Sender, m.Text)
	}
	bridge := matrix.NewBridge(client, self, defaultRoom, inbound)

	// Position /sync partagée (exposée par /bridge/health).
	var sinceMu sync.Mutex
	since := ""

	// Boucle /sync résiliente : reprise après erreur, position conservée.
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
		var in struct {
			Thread string
			Sender string
			Text   string
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil || strings.TrimSpace(in.Text) == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		eventID, err := bridge.Forward(r.Context(), matrix.Message{Thread: in.Thread, Sender: in.Sender, Text: in.Text})
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": eventID})
	})

	log.Printf("écoute %s (POST /bridge/out, GET /bridge/health)", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
