// Pont Dring <-> Matrix : texte ET médias. Le Bridge combine le client
// Matrix (API) et l'identité Dring de l'appareil pont.
package matrix

import (
	"context"
	"fmt"
)

// Bridge fait le lien entre un appareil Dring et une salle Matrix.
type Bridge struct {
	client     *Client
	deviceID   string // appareil Dring représenté par ce pont
	senderName string // identité Dring affichée côté Matrix
	defaultRoom string
}

// NewBridge vérifie le jeton (whoami) et prépare le pont ; defaultRoom
// peut être vide si chaque message porte son propre fil.
func NewBridge(ctx context.Context, client *Client, deviceID, senderName, defaultRoom string) (*Bridge, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("matrix: appareil Dring manquant")
	}
	self, err := client.Whoami(ctx)
	if err != nil {
		return nil, err
	}
	_ = self
	return &Bridge{client: client, deviceID: deviceID, senderName: senderName, defaultRoom: defaultRoom}, nil
}

// DeviceID renvoie l'appareil Dring représenté.
func (b *Bridge) DeviceID() string { return b.deviceID }

// Client expose le client Matrix (sync, join, téléchargements).
func (b *Bridge) Client() *Client { return b.client }

// Forward fait partir un message texte Dring vers sa salle Matrix :
// création/jointure paresseuse de la salle, contenu Dring pour que le
// destinataire reconstitue fil et auteur, echo local déjà affiché chez
// l'expéditeur.
func (b *Bridge) Forward(ctx context.Context, m Message) (string, error) {
	room := m.Thread
	if room == "" {
		room = b.defaultRoom
	}
	if room == "" {
		return "", fmt.Errorf("matrix: salle de destination inconnue")
	}
	content := DringContent(m)
	if b.senderName != "" {
		content["dev.dring.sender_name"] = b.senderName
	}
	return b.client.SendText(ctx, room, m.Text, content)
}

// ForwardMedia fait partir un média Dring vers sa salle Matrix :
// téléversement du contenu (mxc://) puis événement
// m.image/m.audio/m.video/m.file avec le contenu Dring (fil, auteur,
// légende). Les octets eux-mêmes ne sont PAS chiffrés côté Matrix :
// côté client Dring, le média repart chiffré vers les contacts via le
// chunking E2EE du moteur.
func (b *Bridge) ForwardMedia(ctx context.Context, m Message, data []byte) (string, error) {
	room := m.Thread
	if room == "" {
		room = b.defaultRoom
	}
	if room == "" {
		return "", fmt.Errorf("matrix: salle de destination inconnue")
	}
	return b.client.SendMedia(ctx, room, m, data)
}
