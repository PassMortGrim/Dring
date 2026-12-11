package relay

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func frameBundlePut(identity [IdentityLen]byte, bundle []byte) []byte {
	msg := []byte{FrameBundlePut}
	msg = append(msg, identity[:]...)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(bundle)))
	msg = append(msg, length[:]...)
	return append(msg, bundle...)
}

func TestBundlePutGetRoundtrip(t *testing.T) {
	r := NewBundleRegistry(10)
	var identity [IdentityLen]byte
	identity[0] = 7
	bundle := []byte(`{"identity":"0707…"}`)

	// Dépôt accepté, lecture identique.
	resp, ok := HandleBundle(r, frameBundlePut(identity, bundle))
	if !ok || !bytes.Equal(resp, ackAccepted) {
		t.Fatalf("dépôt refusé : ok=%v resp=%v", ok, resp)
	}
	resp, ok = HandleBundle(r, append([]byte{FrameBundleGet}, identity[:]...))
	if !ok || len(resp) < 5 || resp[0] != FrameBundle {
		t.Fatalf("lecture invalide : ok=%v resp=%v", ok, resp)
	}
	n := int(binary.BigEndian.Uint32(resp[1:5]))
	if !bytes.Equal(resp[5:5+n], bundle) {
		t.Fatalf("bundle lu différent du bundle déposé")
	}

	// Identité inconnue : réponse avec bundle vide (longueur 0).
	var inconnu [IdentityLen]byte
	inconnu[31] = 1
	resp, ok = HandleBundle(r, append([]byte{FrameBundleGet}, inconnu[:]...))
	if !ok || resp[0] != FrameBundle || binary.BigEndian.Uint32(resp[1:5]) != 0 {
		t.Fatalf("lecture d'une identité inconnue : ok=%v resp=%v", ok, resp)
	}
}

func TestBundleOverwriteEtLimites(t *testing.T) {
	// Annuaire de 3 entrées : a (remplacé), b et c tiennent, d est refusé.
	r := NewBundleRegistry(3)
	var a, b, c [IdentityLen]byte
	a[0], b[0], c[0] = 1, 2, 3

	// République sous la même identité : remplace (prekeys régénérées).
	if !r.Put(a, []byte("v1")) || !r.Put(a, []byte("v2")) {
		t.Fatal("republication refusée")
	}
	if !bytes.Equal(r.Get(a), []byte("v2")) {
		t.Fatal("la republication n'a pas remplacé l'entrée")
	}

	// Limite de taille.
	gros := make([]byte, MaxBundleSize+1)
	if r.Put(b, gros) {
		t.Fatal("bundle trop grand accepté")
	}
	// Limite d'entrées.
	if !r.Put(b, []byte("b")) || !r.Put(c, []byte("c")) {
		t.Fatal("entrées valides refusées")
	}
	var d [IdentityLen]byte
	d[0] = 4
	if r.Put(d, []byte("d")) {
		t.Fatal("annuaire plein non appliqué")
	}

	// Trames invalides : longueur incohérente, tronquée, code inconnu.
	bon := frameBundlePut(a, []byte("x"))
	mauvais := append([]byte{}, bon...)
	mauvais[1+IdentityLen] = 0xff
	if _, ok := HandleBundle(r, mauvais); ok {
		t.Fatal("longueur incohérente acceptée")
	}
	if _, ok := HandleBundle(r, bon[:5]); ok {
		t.Fatal("trame tronquée acceptée")
	}
	if _, ok := HandleBundle(r, []byte{0x99}); ok {
		t.Fatal("code inconnu accepté")
	}
}
