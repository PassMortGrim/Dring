// Package relay implémente le protocole relais côté serveur Go, identique
// à core/src/relay.rs (Rust). Le backend Dring joue le rôle de relais
// store-and-forward : il range les enveloppes chiffrées de bout en bout par
// destinataire et les remet dès que le destinataire se présente. Il ne peut
// rien lire : le contenu est chiffré (Double Ratchet) et l'expéditeur peut
// être scellé (sealed sender).
//
// Protocole (un message binaire WebSocket = un message du protocole) :
//
//   Client -> relais :
//     0x10 RelayPut   : [0x10][len u32 BE][enveloppe]      -> ack [0x01|0x00]
//     0x11 RelayFetch : [0x11][identité 32]                -> livraison 0x12
//   Relais -> client :
//     0x12 RelayDeliver : [0x12][count u32 BE]([len u32 BE][enveloppe])*
//
// Sur WebSocket, la confidentialité du transport repose sur TLS (wss://) ;
// le canal Noise XX du core (core/src/transport/channel.rs) reste la voie
// native et son exposition côté WASM est planifiée.
package relay

import (
	"encoding/binary"
	"errors"
)

const (
	// RelayPut : dépôt d'une enveloppe au relais.
	RelayPut = 0x10
	// RelayFetch : récupération des enveloppes en attente.
	RelayFetch = 0x11
	// RelayDeliver : livraison par le relais.
	RelayDeliver = 0x12

	// EnvelopeHeaderLen : id(8) + recipient(32) + sender(32) + created(8)
	// + expires(8) + len(4), soit 92 octets, identique à sync/envelope.rs.
	EnvelopeHeaderLen = 92

	// MaxEnvelopeSize protège le relais contre les enveloppes géantes.
	MaxEnvelopeSize = 1 << 20 // 1 Mio

	// IdentityLen : taille d'une identité Ed25519.
	IdentityLen = 32
)

// ErrMalformed signale une enveloppe ou un message de protocole invalide.
var ErrMalformed = errors.New("relay: enveloppe malformée")

// Enveloppe de transport opaque, miroir de core/src/sync/envelope.rs.
type Envelope struct {
	ID         uint64
	Recipient  [IdentityLen]byte
	Sender     [IdentityLen]byte // zéros si sealed sender
	Ciphertext []byte
	CreatedAt  uint64 // secondes unix
	ExpiresAt  uint64 // secondes unix
}

// SealSender masque l'expéditeur avant transit chez un relais. L'identité
// réelle reste portée dans le message chiffré : seul le champ visible des
// relais est effacé.
func (e *Envelope) SealSender() {
	e.Sender = [IdentityLen]byte{}
}

// Expired indique si l'enveloppe a dépassé sa durée de vie.
func (e *Envelope) Expired(now uint64) bool {
	return now >= e.ExpiresAt
}

// ToBytes sérialise l'enveloppe au format binaire compact du core :
// id(8) || recipient(32) || sender(32) || created(8) || expires(8) || len(4) || ciphertext.
func (e *Envelope) ToBytes() []byte {
	out := make([]byte, 0, EnvelopeHeaderLen+len(e.Ciphertext))
	var scratch [8]byte
	binary.BigEndian.PutUint64(scratch[:], e.ID)
	out = append(out, scratch[:]...)
	out = append(out, e.Recipient[:]...)
	out = append(out, e.Sender[:]...)
	binary.BigEndian.PutUint64(scratch[:], e.CreatedAt)
	out = append(out, scratch[:]...)
	binary.BigEndian.PutUint64(scratch[:], e.ExpiresAt)
	out = append(out, scratch[:]...)
	binary.BigEndian.PutUint32(scratch[:4], uint32(len(e.Ciphertext)))
	out = append(out, scratch[:4]...)
	out = append(out, e.Ciphertext...)
	return out
}

// DecodeEnvelope désérialise strictement une enveloppe (longueur exacte).
func DecodeEnvelope(b []byte) (Envelope, error) {
	if len(b) < EnvelopeHeaderLen {
		return Envelope{}, ErrMalformed
	}
	var e Envelope
	e.ID = binary.BigEndian.Uint64(b[:8])
	copy(e.Recipient[:], b[8:40])
	copy(e.Sender[:], b[40:72])
	e.CreatedAt = binary.BigEndian.Uint64(b[72:80])
	e.ExpiresAt = binary.BigEndian.Uint64(b[80:88])
	n := int(binary.BigEndian.Uint32(b[88:92]))
	if n != len(b)-EnvelopeHeaderLen || n > MaxEnvelopeSize {
		return Envelope{}, ErrMalformed
	}
	e.Ciphertext = append([]byte(nil), b[EnvelopeHeaderLen:]...)
	return e, nil
}
