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

// wireEnvelope est la forme JSON de l'enveloppe déposée au serveur.
type wireEnvelope struct {
	EventID           string        `json:"event_id"`
	RecipientDeviceID string        `json:"recipient_device_id"`
	Thread            string        `json:"thread"`
	Sender            string        `json:"sender"`
	Text              string        `json:"text"`
	Media             *MediaContent `json:"media,omitempty"`
}

// Deliver dépose le message dans la boîte du pont côté serveur ; le
// média éventuel voyage en base64 dans la même enveloppe (borné à
// MaxMediaBytes, validé ici avant l'envoi).
func (d *Deliverer) Deliver(ctx context.Context, m Message) error {
	if m.EventID == "" {
		return fmt.Errorf("matrix: event_id manquant")
	}
	if m.Media != nil && len(m.Media.Data) > MaxMediaBytes {
		return fmt.Errorf("matrix: média de %d octets, borné à %d", len(m.Media.Data), MaxMediaBytes)
	}
	raw, err := json.Marshal(wireEnvelope{
		EventID:           m.EventID,
		RecipientDeviceID: d.deviceID,
		Thread:            m.Thread,
		Sender:            m.Sender,
		Text:              m.Text,
		Media:             m.Media,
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
