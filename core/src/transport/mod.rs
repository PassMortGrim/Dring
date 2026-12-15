//! Couche transport pluggable de Dring.
//!
//! Le même message chiffré (enveloppe opaque, Double Ratchet) peut emprunter
//! n'importe quel transport sans jamais être déchiffré en route :
//!
//! - `tcp`       : TCP direct vers un serveur auto-hébergé ou fédéré (Noise XX) ;
//! - `quic`      : QUIC vers un serveur auto-hébergé (TLS 1.3 épinglable + Noise XX) ;
//! - `tor`       : Tor via SOCKS5 (tor système ou arti), onion services v3 ;
//! - `discovery` : découverte locale LAN par beacon UDP (mDNS à venir) ;
//! - `mesh`      : fragmentation pour les réseaux maillés LoRa (Meshtastic).
//!
//! Le chiffrement de session est systématique : il n'existe aucun mode en clair.

pub mod channel;
pub mod discovery;
pub mod mesh;
pub mod tcp;
#[cfg(feature = "quic")]
pub mod quic;
pub mod tor;

/// Transports disponibles, avec l'ordre de bascule automatique :
/// Internet > Tor > P2P local > mesh radio.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// TCP + Noise vers un serveur (nécessite Internet).
    TcpServer,
    /// Onion services v3 via Tor (nécessite Internet).
    TorOnion,
    /// P2P local : LAN, Wi-Fi Direct, Bluetooth LE (sans Internet).
    LocalP2p,
    /// Mesh radio LoRa via une passerelle Meshtastic (sans Internet).
    MeshLora,
}

impl TransportKind {
    /// Plus la priorité est basse, plus le transport est utilisé en premier.
    pub fn priority(self) -> u8 {
        match self {
            Self::TcpServer => 0,
            Self::TorOnion => 1,
            Self::LocalP2p => 2,
            Self::MeshLora => 3,
        }
    }

    /// true si le transport dépend d'une connexion Internet.
    pub fn needs_internet(self) -> bool {
        matches!(self, Self::TcpServer | Self::TorOnion)
    }
}

/// Événements remontés par les transports vers le moteur.
#[derive(Clone, Debug)]
pub enum TransportEvent {
    PeerDiscovered { peer_id: [u8; 32], kind: TransportKind },
    PeerLost { peer_id: [u8; 32] },
    EnvelopeReceived { peer_id: [u8; 32], payload: Vec<u8> },
    TransportReady { kind: TransportKind },
    TransportFailed { kind: TransportKind, reason: String },
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("transport unavailable: {0}")]
    Unavailable(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("handshake or authentication failed")]
    Handshake,
    #[error("frame too large (max {max} bytes)")]
    TooLarge { max: usize },
}

/// Sélecteur de transport : bascule automatique selon la disponibilité.
#[derive(Default)]
pub struct TransportSelector {
    available: Vec<TransportKind>,
}

impl TransportSelector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_available(&mut self, kind: TransportKind) {
        if !self.available.contains(&kind) {
            self.available.push(kind);
        }
    }

    pub fn mark_unavailable(&mut self, kind: TransportKind) {
        self.available.retain(|k| *k != kind);
    }

    /// Meilleur transport disponible (priorité la plus basse).
    pub fn best(&self) -> Option<TransportKind> {
        self.available.iter().copied().min_by_key(|k| k.priority())
    }

    /// Meilleur transport disponible sans Internet.
    pub fn best_offline(&self) -> Option<TransportKind> {
        self.available
            .iter()
            .copied()
            .filter(|k| !k.needs_internet())
            .min_by_key(|k| k.priority())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_order() {
        let mut sel = TransportSelector::new();
        assert!(sel.best().is_none());
        sel.mark_available(TransportKind::MeshLora);
        sel.mark_available(TransportKind::TorOnion);
        sel.mark_available(TransportKind::LocalP2p);
        assert_eq!(sel.best(), Some(TransportKind::TorOnion));
        // Sans Internet : Tor et TCP sont écartés.
        assert_eq!(sel.best_offline(), Some(TransportKind::LocalP2p));
        sel.mark_unavailable(TransportKind::LocalP2p);
        assert_eq!(sel.best_offline(), Some(TransportKind::MeshLora));
    }

    #[test]
    fn internet_requirement() {
        assert!(TransportKind::TcpServer.needs_internet());
        assert!(TransportKind::TorOnion.needs_internet());
        assert!(!TransportKind::LocalP2p.needs_internet());
        assert!(!TransportKind::MeshLora.needs_internet());
    }
}
