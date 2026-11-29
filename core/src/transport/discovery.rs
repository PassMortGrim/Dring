//! Découverte locale par beacon UDP (réseau local).
//!
//! Beacon minimaliste multiplateforme : DRNG || id (32) || port d'écoute (2).
//! mDNS/DNS-SD, Wi-Fi Direct/Wi-Fi Aware (Android) et Multipeer Connectivity
//! (iOS) seront ajoutés côté plateformes ; ce beacon sert de socle commun
//! pour le fonctionnement sans Internet.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use super::TransportError;

pub const BEACON_MAGIC: &[u8; 4] = b"DRNG";
pub const DEFAULT_BEACON_PORT: u16 = 48765;
const PEER_TTL: Duration = Duration::from_secs(90);

#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub id: [u8; 32],
    pub listen_port: u16,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

/// Découverte de pairs sur le réseau local.
pub struct LocalDiscovery {
    socket: Arc<UdpSocket>,
    self_id: [u8; 32],
    listen_port: u16,
    peers: Arc<Mutex<HashMap<[u8; 32], PeerInfo>>>,
}

impl LocalDiscovery {
    /// Démarre la découverte : socket UDP liée sur toutes les interfaces.
    pub async fn new(self_id: [u8; 32], listen_port: u16) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.set_broadcast(true)?;
        Ok(Self {
            socket: Arc::new(socket),
            self_id,
            listen_port,
            peers: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Beacon = DRNG || id (32) || port (2).
    pub fn beacon(&self) -> Vec<u8> {
        let mut beacon = Vec::with_capacity(38);
        beacon.extend_from_slice(BEACON_MAGIC);
        beacon.extend_from_slice(&self.self_id);
        beacon.extend_from_slice(&self.listen_port.to_be_bytes());
        beacon
    }

    /// Envoie notre beacon à une adresse (broadcast LAN en production).
    pub async fn announce(&self, broadcast: SocketAddr) -> Result<(), TransportError> {
        self.socket.send_to(&self.beacon(), broadcast).await?;
        Ok(())
    }

    /// Traite un beacon entrant ; Some si un pair est nouveau ou rafraîchi.
    /// Les beacons auto-émis (même identité) sont ignorés.
    pub fn ingest(&self, packet: &[u8], from: SocketAddr) -> Option<PeerInfo> {
        if packet.len() != 38 || &packet[..4] != BEACON_MAGIC {
            return None;
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&packet[4..36]);
        if id == self.self_id {
            return None;
        }
        let port = u16::from_be_bytes([packet[36], packet[37]]);
        let info = PeerInfo { id, listen_port: port, addr: from, last_seen: Instant::now() };
        self.peers.lock().expect("peers lock").insert(id, info.clone());
        Some(info)
    }

    /// Boucle de service : annonce puis écoute, alternativement.
    /// Les pairs absents depuis PEER_TTL sont oubliés.
    pub async fn run(self: Arc<Self>, broadcast: SocketAddr, interval: Duration) {
        let socket = self.socket.clone();
        let mut buf = [0u8; 64];
        loop {
            let _ = socket.send_to(&self.beacon(), broadcast).await;
            if let Ok(Ok((len, from))) =
                tokio::time::timeout(interval, socket.recv_from(&mut buf)).await
            {
                self.ingest(&buf[..len], from);
            }
            self.peers
                .lock()
                .expect("peers lock")
                .retain(|_, p| p.last_seen.elapsed() < PEER_TTL);
        }
    }

    /// Instantané des pairs actuellement visibles.
    pub fn peers(&self) -> Vec<PeerInfo> {
        self.peers.lock().expect("peers lock").values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn beacon_and_ingest() {
        let a = LocalDiscovery::new([1u8; 32], 8080).await.unwrap();
        let b = LocalDiscovery::new([2u8; 32], 9090).await.unwrap();
        let b_addr = b.socket.local_addr().unwrap();

        a.announce(b_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), b.socket.recv_from(&mut buf))
            .await
            .expect("timeout")
            .expect("recv");
        let peer = b.ingest(&buf[..len], from).expect("new peer");
        assert_eq!(peer.id, [1u8; 32]);
        assert_eq!(peer.listen_port, 8080);
        assert_eq!(b.peers().len(), 1);

        // Un pair ignore son propre beacon.
        assert!(b.ingest(&b.beacon(), b_addr).is_none());
        // Paquets invalides ignorés.
        assert!(b.ingest(&[0u8; 10], from).is_none());
    }
}
