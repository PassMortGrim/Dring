// Annuaire public de bundles du relais : l'échange de contacts sans
// copier-coller. Chaque client y dépose son bundle JSON (dring:v4) sous
// son identité Ed25519, et récupère celui de ses contacts par identité.
//
// Le relais n'est PAS un point de confiance pour la validité des
// bundles : ils sont publics et leur contenu (signatures Ed25519 +
// ML-DSA sur l'identité et la Signed PreKey) est vérifié par le client
// au moment de l'ajout (add_contact). Un attaquant qui publierait un
// bundle sous l'identité d'autrui est bloqué par ces signatures : le
// champ identité du bundle ne correspondra pas à la clé de signature.
// Le client doit de toute façon vérifier que l'identité annoncée du
// bundle correspond à celle demandée (défense en profondeur).
//
// Stockage en mémoire, borné (nombre d'entrées et taille par bundle) ;
// les données sont publiques et re-déposables à volonté, leur perte ne
// compromet rien (chaque client republie à la connexion).

package relay

import (
	"encoding/binary"
	"sync"
)

// Annuaire : dépôt d'un bundle (0x13) et lecture (0x14).
const (
	FrameBundlePut  = 0x13
	FrameBundleGet  = 0x14
	FrameBundle     = 0x15
	// Taille max d'un bundle (dring:v4 : ~4 Kio avec ML-DSA + ML-KEM).
	MaxBundleSize = 16 * 1024
	// Nombre max de bundles en mémoire (parité avec le quota
	// d'enveloppes, ordre de grandeur d'un petit relais communautaire).
	DefaultBundleLimit = 10000
)

// BundleRegistry : annuaire en mémoire, à une entrée par identité
// (la dernière publication remplace la précédente, cf. prekeys
// régénérées à chaque lancement).
type BundleRegistry struct {
	mu      sync.RWMutex
	entries map[string][]byte
	limit   int
}

func NewBundleRegistry(limit int) *BundleRegistry {
	if limit <= 0 {
		limit = DefaultBundleLimit
	}
	return &BundleRegistry{entries: make(map[string][]byte), limit: limit}
}

// Put dépose un bundle pour cette identité ; false si refusé (trop
// grand, ou annuaire plein pour une nouvelle identité).
func (r *BundleRegistry) Put(identity [IdentityLen]byte, bundle []byte) bool {
	if len(bundle) == 0 || len(bundle) > MaxBundleSize {
		return false
	}
	key := string(identity[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[key]; !exists && len(r.entries) >= r.limit {
		return false
	}
	stored := make([]byte, len(bundle))
	copy(stored, bundle)
	r.entries[key] = stored
	return true
}

// Get renvoie le bundle déposé pour cette identité (vide si inconnu).
func (r *BundleRegistry) Get(identity [IdentityLen]byte) []byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	bundle := r.entries[string(identity[:])]
	if bundle == nil {
		return nil
	}
	out := make([]byte, len(bundle))
	copy(out, bundle)
	return out
}

// HandleBundle traite une trame d'annuaire (0x13/0x14) et renvoie la
// réponse binaire (0x15 pour une lecture, ack pour un dépôt).
// ok=false signale une trame invalide : l'appelant ferme la connexion.
func HandleBundle(r *BundleRegistry, msg []byte) (resp []byte, ok bool) {
	if r == nil || len(msg) < 1 {
		return nil, false
	}
	switch msg[0] {
	case FrameBundlePut:
		if len(msg) < 1+IdentityLen+4 {
			return nil, false
		}
		var identity [IdentityLen]byte
		copy(identity[:], msg[1:1+IdentityLen])
		n := int(binary.BigEndian.Uint32(msg[1+IdentityLen : 5+IdentityLen]))
		if n != len(msg)-5-IdentityLen {
			return nil, false
		}
		if r.Put(identity, msg[5+IdentityLen:]) {
			return ackAccepted, true
		}
		return ackRefused, true
	case FrameBundleGet:
		if len(msg) != 1+IdentityLen {
			return nil, false
		}
		var identity [IdentityLen]byte
		copy(identity[:], msg[1:])
		bundle := r.Get(identity)
		resp := []byte{FrameBundle}
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(bundle)))
		resp = append(resp, length[:]...)
		resp = append(resp, bundle...)
		return resp, true
	default:
		return nil, false
	}
}
