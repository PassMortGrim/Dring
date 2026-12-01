// Livraison des messages Matrix entrants vers le serveur Dring
// (webhook d'entrée du pont, authentifié par secret partagé).
package matrix

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// Deliverer pousse chaque message entrant vers le webhook serveur
// (POST /api/v1/bridge/envelopes). La remise est au mieux une fois :
// le serveur déduplique par (destinataire, event_id).
type Deliverer struct {
	url      string // webhook complet
	secret   string // X-Dring-Bridge-Secret
	deviceID string // appareil Dring destinataire
	http     HTTP
}

// NewDeliverer prépare la livraison ; hc injectable pour les tests.
func NewDeliverer(webhookURL, secret, deviceID string, hc HTTP) (*Deliverer, error) {
	if webhookURL == "" || secret == "" || deviceID == "" {
		return nil, fmt.Errorf("matrix: webhook, secret ou appareil destinataire vide")
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Deliverer{url: webhookURL, secret: secret, deviceID: deviceID, http: hc}, nil
}

// Deliver dépose le message dans la boîte du pont côté serveur.
func (d *Deliverer) Deliver(ctx context.Context, m Message) error {
	if m.EventID == "" {
		return fmt.Errorf("matrix: event_id manquant")
	}
	raw, err := json.Marshal(map[string]string{
		"event_id":            m.EventID,
		"recipient_device_id": d.deviceID,
		"thread":              m.Thread,
		"sender":              m.Sender,
		"text":                m.Text,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Dring-Bridge-Secret", d.secret)
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("matrix: webhook HTTP %d", resp.StatusCode)
	}
	return nil
}
