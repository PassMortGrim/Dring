//! Relais store-and-forward pour serveurs auto-hébergés et pairs.
//!
//! Le relais range les enveloppes par destinataire et les leur remet dès
//! qu'il se présente (reconnexion, retour en zone mesh). Il ne peut rien
//! lire : le contenu est chiffré de bout en bout et l'expéditeur peut être
//! masqué (sealed sender).

use std::collections::HashMap;

use super::envelope::Envelope;

/// Relais store-and-forward.
#[derive(Default)]
pub struct Forwarder {
    boxes: HashMap<[u8; 32], HashMap<u64, Envelope>>,
    max_per_recipient: usize,
}

impl Forwarder {
    /// max_per_recipient protège le relais contre le remplissage abusif.
    pub fn new(max_per_recipient: usize) -> Self {
        Self { boxes: HashMap::new(), max_per_recipient }
    }

    /// Range une enveloppe pour son destinataire (dédupliquée par identifiant).
    /// Renvoie false si le quota du destinataire est saturé.
    pub fn accept(&mut self, envelope: Envelope) -> bool {
        let box_ = self.boxes.entry(envelope.recipient).or_default();
        if box_.contains_key(&envelope.id) {
            return true; // idempotent : déjà connu
        }
        if box_.len() >= self.max_per_recipient {
            return false;
        }
        box_.insert(envelope.id, envelope);
        true
    }

    /// Remet toutes les enveloppes d'un destinataire revenu en ligne,
    /// de la plus ancienne à la plus récente.
    pub fn flush(&mut self, recipient: &[u8; 32]) -> Vec<Envelope> {
        match self.boxes.remove(recipient) {
            Some(box_) => {
                let mut envelopes: Vec<Envelope> = box_.into_values().collect();
                envelopes.sort_by_key(|e| (e.created_at, e.id));
                envelopes
            }
            None => Vec::new(),
        }
    }

    /// Purge les enveloppes expirées ; renvoie le nombre supprimé.
    pub fn purge_expired(&mut self, now: u64) -> usize {
        let mut removed = 0;
        for box_ in self.boxes.values_mut() {
            let before = box_.len();
            box_.retain(|_, e| !e.expired(now));
            removed += before - box_.len();
        }
        self.boxes.retain(|_, box_| !box_.is_empty());
        removed
    }

    /// Nombre d'enveloppes en attente pour un destinataire.
    pub fn pending_for(&self, recipient: &[u8; 32]) -> usize {
        self.boxes.get(recipient).map_or(0, |b| b.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(id: u64, recipient: u8, created: u64, expires: u64) -> Envelope {
        Envelope {
            id,
            recipient: [recipient; 32],
            sender: [9; 32],
            ciphertext: vec![1; 8],
            created_at: created,
            expires_at: expires,
        }
    }

    #[test]
    fn store_forward_and_dedup() {
        let mut relay = Forwarder::new(10);
        assert!(relay.accept(envelope(1, 1, 10, 1000)));
        assert!(relay.accept(envelope(2, 1, 20, 1000)));
        assert!(relay.accept(envelope(3, 2, 5, 1000)));

        // Doublon idempotent.
        assert!(relay.accept(envelope(1, 1, 10, 1000)));
        assert_eq!(relay.pending_for(&[1; 32]), 2);

        let delivered = relay.flush(&[1; 32]);
        assert_eq!(delivered.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(relay.pending_for(&[1; 32]), 0);
        assert!(relay.flush(&[1; 32]).is_empty());
    }

    #[test]
    fn quota_and_purge() {
        let mut relay = Forwarder::new(2);
        assert!(relay.accept(envelope(1, 1, 0, 100)));
        assert!(relay.accept(envelope(2, 1, 0, 100)));
        // Quota saturé.
        assert!(!relay.accept(envelope(3, 1, 0, 100)));

        // Purge des expirées.
        assert_eq!(relay.purge_expired(100), 2);
        assert_eq!(relay.pending_for(&[1; 32]), 0);
    }
}
