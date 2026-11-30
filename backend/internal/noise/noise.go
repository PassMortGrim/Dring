// Package noise implémente le handshake Noise_XX_25519_ChaChaPoly_SHA256
// et le mode transport, conformément à la spécification Noise (révision 34).
//
// Côté clients, le protocole est porté par dring-core (crate snow, Rust) ;
// cette implémentation Go permet au relais WebSocket de répondre au même
// handshake. Elle suit la spécification à la lettre :
//
//   XX :
//     -> e
//     <- e, ee, s, es
//     -> s, se
//
// Après le handshake, Split() donne deux CipherState (initiateur émet avec
// la première, répondeur avec la seconde).
//
// Limites assumées : pas de clés statiques épinglées côté serveur (le
// client authentifie le relais via TLS/wss en production) ; pas de psk.
package noise

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// ProtocolName : exactement 32 octets (h = nom du protocole tel quel).
const ProtocolName = "Noise_XX_25519_ChaChaPoly_SHA256"

var (
	// ErrDecrypt : déchiffrement ou authentification échoués.
	ErrDecrypt = errors.New("noise: déchiffrement échoué")
	// ErrState : handshake ou état invalide.
	ErrState = errors.New("noise: état de handshake invalide")
)

// CipherState : clé de chiffrement + compteur de nonce (format Noise :
// 4 octets nuls || compteur little-endian 64 bits).
type CipherState struct {
	k      [chacha20poly1305.KeySize]byte
	n      uint64
	hasKey bool
}

// EncryptWithAd chiffre avec ad associé ; sans clé, retourne le clair.
func (c *CipherState) EncryptWithAd(ad, plaintext []byte) ([]byte, error) {
	if !c.hasKey {
		return append([]byte(nil), plaintext...), nil
	}
	aead, err := chacha20poly1305.New(c.k[:])
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], c.n)
	c.n++
	return aead.Seal(nil, nonce[:], plaintext, ad), nil
}

// DecryptWithAd déchiffre avec ad associé ; erreur si le nonce déborde ou
// si l'authentification échoue.
func (c *CipherState) DecryptWithAd(ad, ciphertext []byte) ([]byte, error) {
	if !c.hasKey {
		return append([]byte(nil), ciphertext...), nil
	}
	if c.n == ^uint64(0) {
		return nil, ErrState
	}
	aead, err := chacha20poly1305.New(c.k[:])
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], c.n)
	plaintext, err := aead.Open(nil, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	c.n++
	return plaintext, nil
}

// symmetricState : état de handshake (clé de chaîne, hash, chiffreur).
type symmetricState struct {
	ck     [32]byte
	h      [32]byte
	cipher CipherState
}

func initializeSymmetric(protocolName []byte) symmetricState {
	var ss symmetricState
	if len(protocolName) == sha256.Size {
		copy(ss.h[:], protocolName)
	} else if len(protocolName) > sha256.Size {
		ss.h = sha256.Sum256(protocolName)
	} else {
		var padded [32]byte
		copy(padded[:], protocolName)
		ss.h = padded
	}
	ss.ck = ss.h
	// MixHash(prologue) fait partie de l'initialisation, même avec un
	// prologue vide (spécification Noise, rév. 34). snow l'applique ; sans
	// cela les deux implémentations divergent dès le premier message.
	ss.mixHash(nil)
	return ss
}

func (ss *symmetricState) mixKey(ikm []byte) {
	out1, out2 := hkdf2(ss.ck[:], ikm)
	copy(ss.ck[:], out1)
	copy(ss.cipher.k[:], out2)
	ss.cipher.n = 0
	ss.cipher.hasKey = true
}

func (ss *symmetricState) mixHash(data []byte) {
	sum := sha256.Sum256(append(append([]byte(nil), ss.h[:]...), data...))
	ss.h = sum
}

func (ss *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	var ciphertext []byte
	var err error
	if ss.cipher.hasKey {
		ciphertext, err = ss.cipher.EncryptWithAd(ss.h[:], plaintext)
		if err != nil {
			return nil, err
		}
	} else {
		ciphertext = append([]byte(nil), plaintext...)
	}
	ss.mixHash(ciphertext)
	return ciphertext, nil
}

func (ss *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	var plaintext []byte
	var err error
	if ss.cipher.hasKey {
		plaintext, err = ss.cipher.DecryptWithAd(ss.h[:], ciphertext)
		if err != nil {
			return nil, err
		}
	} else {
		plaintext = append([]byte(nil), ciphertext...)
	}
	ss.mixHash(ciphertext)
	return plaintext, nil
}

func (ss *symmetricState) split() (c1, c2 CipherState) {
	out1, out2 := hkdf2(ss.ck[:], nil)
	c1.hasKey, c2.hasKey = true, true
	copy(c1.k[:], out1)
	copy(c2.k[:], out2)
	return c1, c2
}

// hkdf2 : HKDF-SHA256, 2 blocs de sortie (extract + expand RFC 5869).
func hkdf2(chainingKey, ikm []byte) (out1, out2 []byte) {
	mac := hmac.New(sha256.New, chainingKey)
	mac.Write(ikm)
	prk := mac.Sum(nil)

	mac = hmac.New(sha256.New, prk)
	mac.Write([]byte{0x01})
	out1 = mac.Sum(nil)

	mac = hmac.New(sha256.New, prk)
	mac.Write(out1)
	mac.Write([]byte{0x02})
	out2 = mac.Sum(nil)
	return out1, out2
}

type keypair struct {
	priv [32]byte
	pub  [32]byte
}

func generateKeypair() keypair {
	var kp keypair
	if _, err := rand.Read(kp.priv[:]); err != nil {
		panic("noise: entropie indisponible : " + err.Error())
	}
	pub, err := curve25519.X25519(kp.priv[:], curve25519.Basepoint)
	if err != nil {
		panic("noise: X25519 base : " + err.Error())
	}
	copy(kp.pub[:], pub)
	return kp
}

func staticKeypair(priv []byte) (keypair, error) {
	if len(priv) != 32 {
		return keypair{}, fmt.Errorf("noise: clé statique : 32 octets attendus")
	}
	var kp keypair
	copy(kp.priv[:], priv)
	pub, err := curve25519.X25519(kp.priv[:], curve25519.Basepoint)
	if err != nil {
		return keypair{}, err
	}
	copy(kp.pub[:], pub)
	return kp, nil
}

// PublicKeyFromPrivate : clé publique X25519 depuis une clé privée brute.
// Sert à exposer la clé statique du relais pour l'épinglage côté client.
func PublicKeyFromPrivate(priv []byte) ([]byte, error) {
	if len(priv) != 32 {
		return nil, fmt.Errorf("noise: clé privée : 32 octets attendus")
	}
	return curve25519.X25519(priv, curve25519.Basepoint)
}

// HandshakeState : état du handshake XX (initiateur ou répondeur).
type HandshakeState struct {
	ss        symmetricState
	s, e      keypair
	re, rs    []byte
	initiator bool
	writes    int
	reads     int
	finished  bool
}

// NewInitiator démarre un handshake XX en tant qu'initiateur (clé statique générée).
func NewInitiator() (*HandshakeState, error) {
	return NewInitiatorWithStatic(nil)
}

// NewInitiatorWithStatic : initiateur avec clé statique imposée.
func NewInitiatorWithStatic(staticPriv []byte) (*HandshakeState, error) {
	hs := &HandshakeState{initiator: true, ss: initializeSymmetric([]byte(ProtocolName))}
	if staticPriv != nil {
		kp, err := staticKeypair(staticPriv)
		if err != nil {
			return nil, err
		}
		hs.s = kp
	} else {
		hs.s = generateKeypair()
	}
	return hs, nil
}

// NewResponder démarre un handshake XX en tant que répondeur (clé statique générée).
func NewResponder() (*HandshakeState, error) {
	return NewResponderWithStatic(nil)
}

// NewResponderWithStatic : répondeur avec clé statique imposée.
func NewResponderWithStatic(staticPriv []byte) (*HandshakeState, error) {
	hs := &HandshakeState{ss: initializeSymmetric([]byte(ProtocolName))}
	if staticPriv != nil {
		kp, err := staticKeypair(staticPriv)
		if err != nil {
			return nil, err
		}
		hs.s = kp
	} else {
		hs.s = generateKeypair()
	}
	return hs, nil
}

// WriteMessage produit le message de handshake courant (jetons XX + payload).
func (hs *HandshakeState) WriteMessage(payload []byte) ([]byte, error) {
	if hs.finished {
		return nil, ErrState
	}
	var msg []byte
	switch {
	case hs.initiator && hs.writes == 0: // -> e
		hs.e = generateKeypair()
		hs.ss.mixHash(hs.e.pub[:])
		msg = append(msg, hs.e.pub[:]...)
	case hs.initiator && hs.writes == 1: // -> s, se
		ct, err := hs.ss.encryptAndHash(hs.s.pub[:])
		if err != nil {
			return nil, err
		}
		msg = append(msg, ct...)
		dh, err := curve25519.X25519(hs.s.priv[:], hs.re) // se
		if err != nil {
			return nil, err
		}
		hs.ss.mixKey(dh)
	case !hs.initiator && hs.writes == 0: // <- e, ee, s, es
		if hs.re == nil {
			return nil, ErrState
		}
		hs.e = generateKeypair()
		hs.ss.mixHash(hs.e.pub[:])
		msg = append(msg, hs.e.pub[:]...)
		dh, err := curve25519.X25519(hs.e.priv[:], hs.re) // ee
		if err != nil {
			return nil, err
		}
		hs.ss.mixKey(dh)
		ct, err := hs.ss.encryptAndHash(hs.s.pub[:]) // s
		if err != nil {
			return nil, err
		}
		msg = append(msg, ct...)
		dh2, err := curve25519.X25519(hs.s.priv[:], hs.re) // es
		if err != nil {
			return nil, err
		}
		hs.ss.mixKey(dh2)
	default:
		return nil, ErrState
	}
	// Payload : toujours via encryptAndHash, qui mélange le résultat dans
	// h même sans clé (exigence de la spécification Noise).
	pt, err := hs.ss.encryptAndHash(payload)
	if err != nil {
		return nil, err
	}
	msg = append(msg, pt...)
	hs.writes++
	// Fini seulement quand les 3 messages XX ont circulé : côté répondeur,
	// il reste le message 3 à lire après l'écriture du message 2.
	hs.finished = hs.writes+hs.reads == 3
	return msg, nil
}

// ReadMessage consomme un message de handshake reçu.
func (hs *HandshakeState) ReadMessage(message []byte) ([]byte, error) {
	if hs.finished {
		return nil, ErrState
	}
	var payload []byte
	var err error
	switch {
	case hs.initiator && hs.reads == 0: // <- e, ee, s, es
		if len(message) < 32+48 { // e (32) + s chiffré (32+16)
			return nil, ErrState
		}
		hs.re = append([]byte(nil), message[:32]...)
		hs.ss.mixHash(hs.re)
		dh, err2 := curve25519.X25519(hs.e.priv[:], hs.re) // ee
		if err2 != nil {
			return nil, err2
		}
		hs.ss.mixKey(dh)
		rs, err2 := hs.ss.decryptAndHash(message[32:80]) // s
		if err2 != nil {
			return nil, err2
		}
		hs.rs = rs
		dh2, err2 := curve25519.X25519(hs.e.priv[:], hs.rs) // es
		if err2 != nil {
			return nil, err2
		}
		hs.ss.mixKey(dh2)
		if len(message) > 80 {
			payload, err = hs.ss.decryptAndHash(message[80:])
			if err != nil {
				return nil, err
			}
		}
	case !hs.initiator && hs.reads == 0: // -> e
		if len(message) < 32 {
			return nil, ErrState
		}
		hs.re = append([]byte(nil), message[:32]...)
		hs.ss.mixHash(hs.re)
		payload, err = hs.ss.decryptAndHash(message[32:])
		if err != nil {
			return nil, err
		}
	case !hs.initiator && hs.reads == 1: // -> s, se
		if len(message) < 48 { // s chiffré (32+16)
			return nil, ErrState
		}
		if hs.e.priv == ([32]byte{}) {
			return nil, ErrState
		}
		rs, err2 := hs.ss.decryptAndHash(message[:48]) // s
		if err2 != nil {
			return nil, err2
		}
		hs.rs = rs
		dh, err2 := curve25519.X25519(hs.e.priv[:], hs.rs) // se
		if err2 != nil {
			return nil, err2
		}
		hs.ss.mixKey(dh)
		if len(message) > 48 {
			payload, err = hs.ss.decryptAndHash(message[48:])
			if err != nil {
				return nil, err
			}
		}
	default:
		return nil, ErrState
	}
	hs.reads++
	return payload, nil
}

// Finished : true quand tous les messages XX ont circulé.
func (hs *HandshakeState) Finished() bool {
	return hs.finished
}

// RemoteStatic : clé statique publique du pair (après handshake).
func (hs *HandshakeState) RemoteStatic() []byte {
	return hs.rs
}

// Split donne les deux états de transport : l'initiateur émet avec le
// premier, le répondeur avec le second.
func (hs *HandshakeState) Split() (send, recv *CipherState) {
	c1, c2 := hs.ss.split()
	if hs.initiator {
		return &c1, &c2
	}
	return &c2, &c1
}
