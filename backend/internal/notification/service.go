// Package notification publie les notifications push de réveil.
//
// Souveraineté (voir README) : le MVP cible Ntfy (UnifiedPush,
// auto-hébergeable). APNs/FCM sont des dépendances non françaises
// documentées ; leurs payloads sont vides : uniquement un identifiant de
// réveil anonyme, jamais de contenu de message.
package notification

import (
	"bytes"
	"fmt"
	"net/http"
	"time"
)

type Publisher struct {
	endpoint string
	client   *http.Client
}

// NewNtfy crée un éditeur Ntfy/UnifiedPush (endpoint auto-hébergé).
func NewNtfy(endpoint string) *Publisher {
	return &Publisher{endpoint: endpoint, client: &http.Client{Timeout: 5 * time.Second}}
}

// Push envoie une notification de réveil sans contenu vers un jeton d'appareil.
func (p *Publisher) Push(deviceToken string) error {
	req, err := http.NewRequest(http.MethodPost, p.endpoint, bytes.NewReader(nil))
	if err != nil {
		return err
	}
	req.Header.Set("Title", "Dring")
	req.Header.Set("Tags", "bell")
	req.Header.Set("X-Device", deviceToken)
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy returned status %d", resp.StatusCode)
	}
	return nil
}
