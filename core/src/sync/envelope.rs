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

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("malformed envelope")]
    Malformed,
}

impl Envelope {
    /// true si l'enveloppe a dépassé sa durée de vie.
    pub fn expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Masque l'expéditeur avant transit chez un relais (sealed sender).
    /// L'identité réelle reste portée dans le message chiffré/adressé pour
    /// le destinataire : seul le champ visible des relais est effacé.
    pub fn seal_sender(&mut self) {
        self.sender = [0u8; 32];
    }

    /// Sérialisation binaire compacte :
    /// id(8) || recipient(32) || sender(32) || created(8) || expires(8) || len(4) || ciphertext.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(92 + self.ciphertext.len());
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.recipient);
        out.extend_from_slice(&self.sender);
        out.extend_from_slice(&self.created_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Désérialisation binaire stricte (longueur exacte vérifiée).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() < 92 {
            return Err(EnvelopeError::Malformed);
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&bytes[..8]);
        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&bytes[8..40]);
        let mut sender = [0u8; 32];
        sender.copy_from_slice(&bytes[40..72]);
        let mut created = [0u8; 8];
        created.copy_from_slice(&bytes[72..80]);
        let mut expires = [0u8; 8];
        expires.copy_from_slice(&bytes[80..88]);
        let len = u32::from_be_bytes([bytes[88], bytes[89], bytes[90], bytes[91]]) as usize;
        if bytes.len() != 92 + len {
            return Err(EnvelopeError::Malformed);
        }
        Ok(Self {
            id: u64::from_be_bytes(id),
            recipient,
            sender,
            ciphertext: bytes[92..].to_vec(),
            created_at: u64::from_be_bytes(created),
            expires_at: u64::from_be_bytes(expires),
        })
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

    #[test]
    fn binary_round_trip() {
        let e = sample(42, 1000);
        let bytes = e.to_bytes();
        assert_eq!(bytes.len(), 92 + 3);
        assert_eq!(Envelope::from_bytes(&bytes).unwrap(), e);
        // Troncature ou octet parasite : rejeté.
        assert!(Envelope::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }
}
