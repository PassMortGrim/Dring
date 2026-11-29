// Traitement pur du protocole relais : chaque message entrant produit au
// plus une réponse. Séparé du transport WebSocket pour rester testable sans
// réseau, à l'image de handle_channel dans core/src/relay.rs.
package relay

import "encoding/binary"

// ackAccepted / ackRefused : réponse à un RelayPut.
var (
	ackAccepted = []byte{0x01}
	ackRefused  = []byte{0x00}
)

// HandleMessage traite un message du protocole (0x10 Put, 0x11 Fetch) et
// renvoie la réponse binaire à écrire. ok=false signale un message invalide :
// l'appelant doit alors fermer la connexion, comme le relais Rust.
func HandleMessage(store Store, msg []byte, now uint64) (resp []byte, ok bool) {
	if len(msg) == 0 || store == nil {
		return nil, false
	}
	switch msg[0] {
	case RelayPut:
		return handlePut(store, msg)
	case RelayFetch:
		return handleFetch(store, msg, now)
	default:
		return nil, false
	}
}

func handlePut(store Store, msg []byte) ([]byte, bool) {
	if len(msg) < 5 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint32(msg[1:5]))
	if n != len(msg)-5 || n > MaxEnvelopeSize {
		return nil, false
	}
	envelope, err := DecodeEnvelope(msg[5:])
	if err != nil {
		return nil, false
	}
	envelope.SealSender()
	if store.Accept(envelope) {
		return ackAccepted, true
	}
	return ackRefused, true
}

func handleFetch(store Store, msg []byte, now uint64) ([]byte, bool) {
	if len(msg) != 1+IdentityLen {
		return nil, false
	}
	var recipient [IdentityLen]byte
	copy(recipient[:], msg[1:])
	envelopes := store.Flush(recipient)

	// Ne livre que ce qui n'a pas expiré pendant l'attente (le client
	// revérifie de toute façon : défense en profondeur).
	due := make([]Envelope, 0, len(envelopes))
	for _, e := range envelopes {
		if !e.Expired(now) {
			due = append(due, e)
		}
	}

	resp := make([]byte, 0, 5+len(due)*(4+EnvelopeHeaderLen))
	resp = append(resp, RelayDeliver)
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(due)))
	resp = append(resp, count[:]...)
	for i := range due {
		body := due[i].ToBytes()
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(body)))
		resp = append(resp, length[:]...)
		resp = append(resp, body...)
	}
	return resp, true
}
