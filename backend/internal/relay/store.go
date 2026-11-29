// Abstraction du stockage des boîtes aux lettres du relais : mémoire
// (miroir du Forwarder Rust, pour les tests et les déploiements jetables)
// ou PostgreSQL (persistance entre redémarrages, production).
package relay

// Store est l'interface commune aux deux implémentations du relais.
type Store interface {
	// Accept range une enveloppe (dédupliquée) ; false si quota saturé.
	Accept(e Envelope) bool
	// Flush remet les enveloppes d'un destinataire, triées, et les retire.
	Flush(recipient [IdentityLen]byte) []Envelope
	// PurgeExpired supprime les expirées (RGPD) et renvoie leur nombre.
	PurgeExpired(now uint64) int
	// PendingFor compte les enveloppes en attente d'un destinataire.
	PendingFor(recipient [IdentityLen]byte) int
}

// L'implémentation mémoire satisfait l'interface.
var _ Store = (*Forwarder)(nil)
