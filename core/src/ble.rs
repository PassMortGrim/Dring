//! Transport Bluetooth LE (GATT) : cadrage par MTU et réassemblage.
//!
//! Chaque enveloppe chiffrée est découpée en écritures/notifications GATT
//! de `mtu - 3` octets (3 octets d'en-tête ATT), avec un en-tête de
//! réassemblage (id 4o, total u16, index u16), sans hypothèse d'ordre ni de
//! fiabilité (caractéristiques du BLE). Le MTU est négocié à la connexion
//! (valeur publiée par l'appareil sur une caractéristique dédiée, repli
//! conservateur sans elle, cf. [negotiated_mtu]). Le flux transporté reste
//! une enveloppe E2EE opaque.

use std::collections::HashMap;

pub const BLE_HEADER_LEN: usize = 8;
/// MTU ATT par défaut (20 octets hérités) ; négociable jusqu'à 517.
pub const BLE_MTU_DEFAULT: usize = 20;
/// MTU ATT maximal (BLE 5.1+ : 517 octets).
pub const BLE_MTU_MAX: usize = 517;
/// Repli conservateur quand la négociation n'aboutit pas (piles qui ne
/// montent pas au-delà de 185 malgré la négociation).
pub const BLE_MTU_CONSERVATIVE: usize = 185;

#[derive(Debug, thiserror::Error)]
pub enum BleError {
    #[error("invalid chunk (header too short)")]
    InvalidChunk,
    #[error("chunk index out of range")]
    IndexOutOfRange,
    #[error("mtu too small (min {min})")]
    MtuTooSmall { min: usize },
    #[error("adapter: {0}")]
    Adapter(String),
    #[error("périphérique Dring introuvable")]
    NotFound,
}

/// Négociation du MTU ATT : la valeur annoncée par le périphérique
/// (caractéristique dédiée, lecture GATT) est bornée [20, 517] ; sans
/// annonce (caractéristique absente, valeur illisible), repli conservateur.
pub fn negotiated_mtu(advertised: Option<usize>, fallback: usize) -> usize {
    match advertised {
        Some(mtu) if mtu >= BLE_MTU_DEFAULT => mtu.min(BLE_MTU_MAX),
        _ => fallback,
    }
}

/// Lien GATT : une caractéristique en écriture, une en notification.
pub trait BleLink {
    /// MTU ATT négocié (payload GATT = mtu - 3).
    fn mtu(&self) -> usize;
    /// Écrit une tranche (write-without-response ou notification).
    fn send(&mut self, chunk: &[u8]) -> Result<(), BleError>;
    /// Prochaine tranche reçue (notification), si disponible.
    fn recv(&mut self) -> Option<Vec<u8>>;
}

/// Fragmente un payload pour le lien GATT selon son MTU.
pub fn fragment(payload: &[u8], message_id: u32, mtu: usize) -> Result<Vec<Vec<u8>>, BleError> {
    let chunk_payload = mtu.saturating_sub(3 + BLE_HEADER_LEN);
    if chunk_payload == 0 {
        return Err(BleError::MtuTooSmall { min: 3 + BLE_HEADER_LEN + 1 });
    }
    let total = payload.len().div_ceil(chunk_payload).max(1);
    let mut chunks = Vec::with_capacity(total);
    for index in 0..total {
        let start = index * chunk_payload;
        let end = ((index + 1) * chunk_payload).min(payload.len());
        let mut chunk = Vec::with_capacity(BLE_HEADER_LEN + (end - start));
        chunk.extend_from_slice(&message_id.to_be_bytes());
        chunk.extend_from_slice(&(total as u16).to_be_bytes());
        chunk.extend_from_slice(&(index as u16).to_be_bytes());
        chunk.extend_from_slice(&payload[start..end]);
        chunks.push(chunk);
    }
    Ok(chunks)
}

/// Réassembleur BLE (tranches désordonnées, borné en mémoire).
#[derive(Default)]
pub struct Reassembler {
    partial: HashMap<u32, (usize, HashMap<usize, Vec<u8>>)>,
}

/// Nombre maximal de tranches par message (borne mémoire : 1024 x ~209 o).
const MAX_CHUNKS: usize = 1024;

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingestion d'une tranche ; Some(payload) quand le message est complet.
    pub fn ingest(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, BleError> {
        if chunk.len() < BLE_HEADER_LEN {
            return Err(BleError::InvalidChunk);
        }
        let message_id = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let total = u16::from_be_bytes([chunk[4], chunk[5]]) as usize;
        let index = u16::from_be_bytes([chunk[6], chunk[7]]) as usize;
        if total == 0 || total > MAX_CHUNKS || index >= total {
            return Err(BleError::IndexOutOfRange);
        }
        let entry = self
            .partial
            .entry(message_id)
            .or_insert_with(|| (total, HashMap::new()));
        entry.1.insert(index, chunk[BLE_HEADER_LEN..].to_vec());
        if entry.1.len() == entry.0 {
            let (_, parts) = self.partial.remove(&message_id).expect("entrée présente");
            let mut payload = Vec::new();
            for i in 0..total {
                payload.extend_from_slice(&parts[&i]);
            }
            return Ok(Some(payload));
        }
        Ok(None)
    }
}

/// Session BLE complète : envoi fragmenté + réception réassemblée.
pub struct BleSession<L: BleLink> {
    link: L,
    reassembler: Reassembler,
    next_id: u32,
}

impl<L: BleLink> BleSession<L> {
    pub fn new(link: L) -> Self {
        Self { link, reassembler: Reassembler::new(), next_id: 0 }
    }

    /// Envoie un payload (enveloppe E2EE) en tranches GATT.
    pub fn send(&mut self, payload: &[u8]) -> Result<(), BleError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        for chunk in fragment(payload, id, self.link.mtu())? {
            self.link.send(&chunk)?;
        }
        Ok(())
    }

    /// Draine les notifications reçues ; Some(payload) si un message complet.
    pub fn poll(&mut self) -> Option<Vec<u8>> {
        while let Some(chunk) = self.link.recv() {
            if let Ok(Some(payload)) = self.reassembler.ingest(&chunk) {
                return Some(payload);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn mtu_negotiation_bounds() {
        assert_eq!(negotiated_mtu(Some(247), BLE_MTU_CONSERVATIVE), 247);
        assert_eq!(negotiated_mtu(Some(600), BLE_MTU_CONSERVATIVE), BLE_MTU_MAX);
        assert_eq!(negotiated_mtu(None, BLE_MTU_CONSERVATIVE), BLE_MTU_CONSERVATIVE);
        assert_eq!(negotiated_mtu(Some(10), BLE_MTU_CONSERVATIVE), BLE_MTU_CONSERVATIVE);
        assert_eq!(negotiated_mtu(Some(BLE_MTU_DEFAULT), BLE_MTU_CONSERVATIVE), BLE_MTU_DEFAULT);
    }

    struct TestLink {
        mtu: usize,
        incoming: Rc<RefCell<Vec<Vec<u8>>>>,
        outgoing: Rc<RefCell<Vec<Vec<u8>>>>,
    }

    impl BleLink for TestLink {
        fn mtu(&self) -> usize {
            self.mtu
        }
        fn send(&mut self, chunk: &[u8]) -> Result<(), BleError> {
            self.outgoing.borrow_mut().push(chunk.to_vec());
            Ok(())
        }
        fn recv(&mut self) -> Option<Vec<u8>> {
            self.incoming.borrow_mut().pop()
        }
    }

    #[test]
    fn ble_round_trip_small_mtu() {
        let payload: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let a_to_b = Rc::new(RefCell::new(Vec::new()));
        let b_to_a = Rc::new(RefCell::new(Vec::new()));

        let mut alice = BleSession::new(TestLink { mtu: 20, incoming: b_to_a.clone(), outgoing: a_to_b.clone() });
        let mut bob = BleSession::new(TestLink { mtu: 20, incoming: a_to_b.clone(), outgoing: b_to_a.clone() });

        alice.send(&payload).expect("envoi BLE");
        // Réception désordonnée (pile LIFO du test) : le réassemblage tient.
        assert_eq!(bob.poll(), Some(payload));
    }

    #[test]
    fn rejects_small_mtu_and_bad_chunks() {
        assert!(fragment(b"x", 1, 10).is_err()); // 10 - 3 - 8 < 1
        assert!(fragment(b"x", 1, BLE_MTU_DEFAULT).is_ok());

        let mut reassembler = Reassembler::new();
        assert!(reassembler.ingest(&[0u8; 5]).is_err());
        let mut bad = fragment(b"hello", 7, BLE_MTU_DEFAULT).unwrap().remove(0);
        bad[6] = 0xFF; // index hors bornes
        assert!(reassembler.ingest(&bad).is_err());
    }
}

// Adaptateur natif BLE : btleplug (BlueZ, CoreBluetooth, WinRT).
// Jamais compilé pour la cible WASM (le client web passe par Web
// Bluetooth, cf. clients/web/src/lib/transport/ble.ts).
#[cfg(all(not(target_arch = "wasm32"), feature = "ble"))]
pub mod native;
