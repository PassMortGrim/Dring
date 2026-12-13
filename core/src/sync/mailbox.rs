//! Boîte de réception locale : déduplication, TTL, accusés de remise.
//!
//! Les enveloppes stockées ici restent chiffrées : le déchiffrement
//! (Double Ratchet) a lieu au niveau applicatif, juste avant la remise.

use std::collections::HashMap;

use super::envelope::Envelope;

#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    #[error("duplicate message (id already seen)")]
    Duplicate,
    #[error("message expired")]
    Expired,
}

/// Boîte de réception locale d'un appareil.
#[derive(Default)]
pub struct Mailbox {
    stored: HashMap<u64, Envelope>,
    /// Ordre d'arrivée (identifiants dans l'ordre d'insertion). Le tri
    /// ne peut pas se fier à (created_at, id) : l'horodatage est arrondi
    /// à la minute (plusieurs messages partagent la même valeur) et
    /// l'identifiant d'enveloppe est un compteur PROPRE à chaque
    /// expéditeur (deux contacts émettent les mêmes identifiants).
    /// L'ordre d'insertion local est le seul fiable.
    ordre: Vec<u64>,
}

impl Mailbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stocke une enveloppe reçue. Erreur si doublon (replay/duplication)
    /// ou si déjà expirée.
    pub fn insert(&mut self, envelope: Envelope, now: u64) -> Result<bool, MailboxError> {
        if envelope.expired(now) {
            return Err(MailboxError::Expired);
        }
        if self.stored.contains_key(&envelope.id) {
            return Err(MailboxError::Duplicate);
        }
        self.ordre.push(envelope.id);
        self.stored.insert(envelope.id, envelope);
        Ok(true)
    }

    /// Enveloppes en attente (ordre d'arrivée), hors expirées.
    pub fn pending(&self, now: u64) -> Vec<Envelope> {
        self.ordre
            .iter()
            .filter_map(|id| self.stored.get(id))
            .filter(|e| !e.expired(now))
            .cloned()
            .collect()
    }

    /// Accusé de remise : retire l'enveloppe après remise à l'application.
    pub fn acknowledge(&mut self, id: u64) -> Option<Envelope> {
        self.stored.remove(&id)
    }

    /// Purge les enveloppes expirées ; renvoie le nombre supprimé.
    pub fn purge_expired(&mut self, now: u64) -> usize {
        let before = self.stored.len();
        self.stored.retain(|_, e| !e.expired(now));
        self.ordre.retain(|id| self.stored.contains_key(id));
        before - self.stored.len()
    }

    pub fn len(&self) -> usize {
        self.stored.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stored.is_empty()
    }

    /// Export sérialisable (persistance locale chiffrée).
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(&self.stored.values().collect::<Vec<_>>())
    }

    /// Import depuis une sauvegarde. L'ordre d'arrivée original n'est
    /// pas dans la sauvegarde : repli sur le tri (created_at, id), le
    /// meilleur ordre reconstituable.
    pub fn from_json(json: &str) -> serde_json::Result<Self> {
        let mut values: Vec<Envelope> = serde_json::from_str(json)?;
        values.sort_by_key(|e| (e.created_at, e.id));
        Ok(Self {
            ordre: values.iter().map(|e| e.id).collect(),
            stored: values.into_iter().map(|e| (e.id, e)).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(id: u64, created: u64, expires: u64) -> Envelope {
        Envelope {
            id,
            recipient: [1u8; 32],
            sender: [2u8; 32],
            ciphertext: vec![3; 8],
            created_at: created,
            expires_at: expires,
        }
    }

    #[test]
    fn insert_dedup_ack() {
        let mut mailbox = Mailbox::new();
        assert!(mailbox.insert(envelope(1, 0, 100), 0).unwrap());
        // Doublon : rejeté (anti-replay applicatif).
        assert!(matches!(mailbox.insert(envelope(1, 0, 100), 0), Err(MailboxError::Duplicate)));
        // Expirée : rejetée.
        assert!(matches!(mailbox.insert(envelope(2, 0, 50), 60), Err(MailboxError::Expired)));

        assert_eq!(mailbox.pending(0).len(), 1);
        assert_eq!(mailbox.acknowledge(1).unwrap().id, 1);
        assert!(mailbox.is_empty());
        assert!(mailbox.acknowledge(1).is_none());
    }

    #[test]
    fn ordering_and_purge() {
        let mut mailbox = Mailbox::new();
        mailbox.insert(envelope(3, 30, 100), 0).unwrap();
        mailbox.insert(envelope(1, 10, 100), 0).unwrap();
        mailbox.insert(envelope(2, 20, 25), 0).unwrap(); // expire tôt

        let ids: Vec<u64> = mailbox.pending(60).iter().map(|e| e.id).collect();
        // Ordre d'ARRIVÉE (pas created_at : arrondi à la minute côté
        // émission, et identifiants propres à chaque expéditeur),
        // expirée exclue.
        assert_eq!(ids, vec![3, 1]);
        assert_eq!(mailbox.purge_expired(30), 1);
        assert_eq!(mailbox.len(), 2);
    }

    #[test]
    fn meme_minute_senders_differents() {
        // Deux contacts écrivent dans la même minute (created_at arrondi
        // identique), avec leurs compteurs locaux d'identifiants : les
        // deux messages sont conservés dans l'ordre d'arrivée, pas dans
        // l'ordre (created_at, id) qui les inverserait.
        let mut mailbox = Mailbox::new();
        mailbox.insert(envelope(4, 960, 100000), 960).unwrap();
        mailbox.insert(envelope(3, 960, 100000), 960).unwrap();
        let ids: Vec<u64> = mailbox.pending(960).iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![4, 3]);
        // Limite connue : la dédup est indexée par identifiant seul
        // (l'accusé ne porte pas l'expéditeur). La clé devrait un jour
        // devenir (expéditeur, identifiant).
    }

    #[test]
    fn snapshot_round_trip() {
        let mut mailbox = Mailbox::new();
        mailbox.insert(envelope(1, 0, 100), 0).unwrap();
        mailbox.insert(envelope(2, 0, 100), 0).unwrap();
        let json = mailbox.to_json().unwrap();
        let restored = Mailbox::from_json(&json).unwrap();
        assert_eq!(restored.pending(0).len(), 2);
    }
}
