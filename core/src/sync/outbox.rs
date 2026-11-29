//! File d'envoi locale : tentatives, backoff exponentiel, persistance.
//!
//! Un message part dès qu'un transport est disponible et attend sinon.
//! Le backoff exponentiel évite de saturer un relais injoignable ; les
//! enveloppes expirées sont purgées (RGPD).

use serde::{Deserialize, Serialize};

use super::envelope::Envelope;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    /// En attente d'un transport disponible.
    Pending,
    /// Transmission en cours.
    InFlight,
    /// Remise à un relais ou au destinataire confirmée.
    Sent,
    /// Abandonnée après le nombre maximal de tentatives.
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub envelope: Envelope,
    pub status: DeliveryStatus,
    pub attempts: u32,
    pub next_attempt_at: u64,
}

/// File d'envoi locale.
pub struct Outbox {
    entries: Vec<OutboxEntry>,
    max_retries: u32,
    base_delay_secs: u64,
    max_backoff_secs: u64,
}

impl Default for Outbox {
    fn default() -> Self {
        Self::new(5, 30, 3600)
    }
}

impl Outbox {
    pub fn new(max_retries: u32, base_delay_secs: u64, max_backoff_secs: u64) -> Self {
        Self { entries: Vec::new(), max_retries, base_delay_secs, max_backoff_secs }
    }

    /// Ajoute une enveloppe à la file (dédupliquée par identifiant).
    pub fn push(&mut self, envelope: Envelope, now: u64) -> bool {
        if self.entries.iter().any(|e| e.envelope.id == envelope.id) {
            return false;
        }
        self.entries.push(OutboxEntry {
            envelope,
            status: DeliveryStatus::Pending,
            attempts: 0,
            next_attempt_at: now,
        });
        true
    }

    /// Enveloppes dont l'envoi est dû ; elles passent en InFlight.
    pub fn due(&mut self, now: u64) -> Vec<Envelope> {
        let mut due = Vec::new();
        for entry in &mut self.entries {
            if entry.status == DeliveryStatus::Pending
                && entry.next_attempt_at <= now
                && !entry.envelope.expired(now)
            {
                entry.status = DeliveryStatus::InFlight;
                due.push(entry.envelope.clone());
            }
        }
        due
    }

    /// Confirme la remise d'une enveloppe.
    pub fn mark_sent(&mut self, id: u64) -> bool {
        match self.entries.iter_mut().find(|e| e.envelope.id == id) {
            Some(entry) => {
                entry.status = DeliveryStatus::Sent;
                true
            }
            None => false,
        }
    }

    /// Échec de transmission : planifie une nouvelle tentative avec backoff
    /// exponentiel, ou abandonne après max_retries. Renvoie le statut résultant.
    pub fn mark_failed(&mut self, id: u64, now: u64) -> Option<DeliveryStatus> {
        let entry = self.entries.iter_mut().find(|e| e.envelope.id == id)?;
        entry.attempts = entry.attempts.saturating_add(1);
        if entry.attempts >= self.max_retries {
            entry.status = DeliveryStatus::Failed;
        } else {
            let shift = entry.attempts.saturating_sub(1).min(20);
            let delay = self
                .base_delay_secs
                .saturating_mul(1u64 << shift)
                .min(self.max_backoff_secs);
            entry.next_attempt_at = now.saturating_add(delay);
            entry.status = DeliveryStatus::Pending;
        }
        Some(entry.status)
    }

    /// Purge les enveloppes expirées ; renvoie le nombre supprimé.
    pub fn purge_expired(&mut self, now: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.envelope.expired(now));
        before - self.entries.len()
    }

    /// Statut d'une enveloppe.
    pub fn status(&self, id: u64) -> Option<DeliveryStatus> {
        self.entries.iter().find(|e| e.envelope.id == id).map(|e| e.status)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Export sérialisable (persistance locale, SQLCipher côté appareil).
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(&self.entries)
    }

    /// Import après redémarrage : toute entrée InFlight repasse en Pending.
    pub fn from_json(json: &str, max_retries: u32, base_delay_secs: u64, max_backoff_secs: u64) -> serde_json::Result<Self> {
        let mut entries: Vec<OutboxEntry> = serde_json::from_str(json)?;
        for entry in &mut entries {
            if entry.status == DeliveryStatus::InFlight {
                entry.status = DeliveryStatus::Pending;
            }
        }
        Ok(Self { entries, max_retries, base_delay_secs, max_backoff_secs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(id: u64, now: u64) -> Envelope {
        Envelope {
            id,
            recipient: [1u8; 32],
            sender: [2u8; 32],
            ciphertext: vec![7; 16],
            created_at: now,
            expires_at: now + 10_000,
        }
    }

    #[test]
    fn due_and_dedup() {
        let mut outbox = Outbox::default();
        assert!(outbox.push(envelope(1, 100), 100));
        // Doublon refusé.
        assert!(!outbox.push(envelope(1, 100), 100));
        assert_eq!(outbox.due(100).len(), 1);
        // InFlight : pas de double envoi.
        assert!(outbox.due(101).is_empty());
        assert_eq!(outbox.status(1), Some(DeliveryStatus::InFlight));
        assert!(outbox.mark_sent(1));
        assert_eq!(outbox.status(1), Some(DeliveryStatus::Sent));
    }

    #[test]
    fn exponential_backoff_then_give_up() {
        let mut outbox = Outbox::new(3, 30, 3600);
        outbox.push(envelope(1, 0), 0);
        assert_eq!(outbox.due(0).len(), 1);

        assert_eq!(outbox.mark_failed(1, 0), Some(DeliveryStatus::Pending));
        assert!(outbox.due(29).is_empty());
        assert_eq!(outbox.due(30).len(), 1); // base : 30 s

        assert_eq!(outbox.mark_failed(1, 30), Some(DeliveryStatus::Pending));
        assert!(outbox.due(89).is_empty());
        assert_eq!(outbox.due(90).len(), 1); // 30 x 2 : 60 s

        assert_eq!(outbox.mark_failed(1, 90), Some(DeliveryStatus::Failed));
        assert!(outbox.due(999_999).is_empty());
    }

    #[test]
    fn purge_and_snapshot() {
        let mut outbox = Outbox::default();
        outbox.push(envelope(1, 0), 0); // expire à 10 000
        outbox.push(envelope(2, 0), 0);
        assert_eq!(outbox.due(0).len(), 2); // les deux passent InFlight

        let snapshot = outbox.to_json().unwrap();
        let mut reloaded = Outbox::from_json(&snapshot, 5, 30, 3600).unwrap();
        // Après redémarrage, les InFlight repassent en Pending.
        assert_eq!(reloaded.status(1), Some(DeliveryStatus::Pending));
        assert_eq!(reloaded.due(0).len(), 2);
        assert_eq!(reloaded.purge_expired(10_000), 2);
        assert!(reloaded.is_empty());
    }
}
