//! Enveloppe de transport : le conteneur opaque de tout message Dring.
//!
//! Le contenu est déjà chiffré de bout en bout (Double Ratchet) avant
//! d'entrer dans la couche de synchronisation : aucun relais (serveur,
//! pair, passerelle LoRa) ne peut le lire.

use serde::{Deserialize, Serialize};

/// Enveloppe de transport opaque.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Envelope {
    /// Identifiant applicatif unique du message (anti-duplication).
    pub id: u64,
    /// Identité Ed25519 du destinataire.
    pub recipient: [u8; 32],
    /// Identité Ed25519 de l'expéditeur (zéros si sealed sender).
    pub sender: [u8; 32],
    /// Contenu chiffré (Double Ratchet) : opaque pour tous les relais.
    pub ciphertext: Vec<u8>,
    /// Création, en secondes unix (arrondi à la minute côté client).
    pub created_at: u64,
    /// Expiration (TTL applicatif / RGPD), en secondes unix.
    pub expires_at: u64,
}

impl Envelope {
    /// true si l'enveloppe a dépassé sa durée de vie.
    pub fn expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Masque l'expéditeur avant transit chez un relais (sealed sender).
    pub fn seal_sender(&mut self) {
        self.sender = [0u8; 32];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(now: u64, ttl: u64) -> Envelope {
        Envelope {
            id: 1,
            recipient: [1u8; 32],
            sender: [2u8; 32],
            ciphertext: vec![9, 9, 9],
            created_at: now,
            expires_at: now + ttl,
        }
    }

    #[test]
    fn expiry_and_sealing() {
        let mut e = sample(1000, 100);
        assert!(!e.expired(1099));
        assert!(e.expired(1100));
        assert_eq!(e.sender, [2u8; 32]);
        e.seal_sender();
        assert_eq!(e.sender, [0u8; 32]);
    }
}
