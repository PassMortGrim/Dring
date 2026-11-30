// Test croisé Noise : initiateur Go (ce paquet, même code que le relais)
// contre répondeur snow (Rust, core/examples/noise_interop).
//
// Le binaire helper est construit par la CI (job core, variable
// DRING_SNOW_HELPER) ; sans lui, le test est sauté pour ne pas bloquer les
// exécutions locales du backend seul. Objectif : prouver que les deux
// implémentations indépendantes du même protocole (spéc rev 34) se
// comprennent, handshake et mode transport.

package noise

import (
	"bufio"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCrossNoise(t *testing.T) {
	helper := os.Getenv("DRING_SNOW_HELPER")
	if helper == "" {
		t.Skip("DRING_SNOW_HELPER absent : le helper snow est construit par le job core de la CI")
	}

	cmd := exec.Command(helper, "responder")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// Le panic ou l'erreur du helper snow doit apparaître dans la sortie du test.
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal("lancement du helper snow :", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	scanner := bufio.NewScanner(stdout)
	send := func(msg []byte) {
		t.Helper()
		if _, err := stdin.Write(append([]byte(hex.EncodeToString(msg)), '\n')); err != nil {
			t.Fatal("écriture vers snow :", err)
		}
	}
	recv := func() []byte {
		t.Helper()
		if !scanner.Scan() {
			t.Fatal("réponse snow absente")
		}
		raw, err := hex.DecodeString(strings.TrimSpace(scanner.Text()))
		if err != nil {
			t.Fatal("hex snow invalide :", err)
		}
		return raw
	}

	hs, err := NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("go h0=%x", hs.ss.h)

	// Message 1 (-> e).
	m1, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("go m1=%x h1=%x", m1, hs.ss.h)
	send(m1)

	// Message 2 (<- e, ee, s, es).
	m2 := recv()
	t.Logf("go m2=%x", m2)
	payload, err := hs.ReadMessage(m2)
	if err != nil {
		t.Logf("go h2=%x", hs.ss.h)
		t.Fatal("message 2 :", err)
	}
	if len(payload) != 0 {
		t.Fatalf("payload inattendu au message 2 : %d octets", len(payload))
	}

	// Message 3 (-> s, se).
	m3, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	send(m3)
	if !hs.Finished() {
		t.Fatal("handshake non terminé après le message 3")
	}

	// Mode transport : Go chiffre, snow déchiffre.
	goSend, goRecv := hs.Split()
	ct, err := goSend.EncryptWithAd(nil, []byte("dring-cross-go"))
	if err != nil {
		t.Fatal(err)
	}
	send(ct)

	// Retour : snow chiffre, Go déchiffre.
	pt, err := goRecv.DecryptWithAd(nil, recv())
	if err != nil {
		t.Fatal("déchiffrement snow :", err)
	}
	if string(pt) != "dring-cross-rust" {
		t.Fatalf("clair retour inattendu : %q", pt)
	}
}
