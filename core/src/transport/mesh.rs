//! Passerelle mesh LoRa (Meshtastic).
//!
//! Meshtastic v2 limite le payload utile (~237 octets par trame LoRa). Le
//! MVP fragmente les enveloppes chiffrées en tranches de 200 octets avec un
//! en-tête (id 8 octets, total u16, index u16) et réassemble à la réception,
//! sans hypothèse d'ordre ni de fiabilité (caractéristiques du mesh radio).
//! L'intégration protobuf native du protocole Meshtastic (série/BLE) est un
//! TODO ; cette couche reste agnostique du média d'acheminement.

use std::collections::HashMap;

pub const CHUNK_PAYLOAD: usize = 200;
pub const HEADER_LEN: usize = 12;

#[derive(Debug, thiserror::Error)]
pub enum MeshError {
    #[error("invalid chunk (header too short)")]
    InvalidChunk,
    #[error("chunk index out of range")]
    IndexOutOfRange,
}

/// Fragmente une enveloppe chiffrée pour la passerelle LoRa.
pub fn fragment(payload: &[u8], message_id: u64) -> Vec<Vec<u8>> {
    let total = payload.len().div_ceil(CHUNK_PAYLOAD).max(1);
    let mut chunks = Vec::with_capacity(total);
    for index in 0..total {
        let start = index * CHUNK_PAYLOAD;
        let end = ((index + 1) * CHUNK_PAYLOAD).min(payload.len());
        let mut chunk = Vec::with_capacity(HEADER_LEN + (end - start));
        chunk.extend_from_slice(&message_id.to_be_bytes());
        chunk.extend_from_slice(&(total as u16).to_be_bytes());
        chunk.extend_from_slice(&(index as u16).to_be_bytes());
        chunk.extend_from_slice(&payload[start..end]);
        chunks.push(chunk);
    }
    chunks
}

#[derive(Default)]
pub struct Reassembler {
    partial: HashMap<u64, (usize, HashMap<usize, Vec<u8>>)>,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingestion d'une tranche ; Some(payload) quand le message est complet.
    pub fn ingest(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, MeshError> {
        if chunk.len() < HEADER_LEN {
            return Err(MeshError::InvalidChunk);
        }
        let mut id_bytes = [0u8; 8];
        id_bytes.copy_from_slice(&chunk[..8]);
        let message_id = u64::from_be_bytes(id_bytes);
        let total = u16::from_be_bytes([chunk[8], chunk[9]]) as usize;
        let index = u16::from_be_bytes([chunk[10], chunk[11]]) as usize;
        if index >= total {
            return Err(MeshError::IndexOutOfRange);
        }
        let entry = self
            .partial
            .entry(message_id)
            .or_insert_with(|| (total, HashMap::new()));
        entry.1.insert(index, chunk[HEADER_LEN..].to_vec());
        if entry.1.len() == entry.0 {
            let (_, parts) = self.partial.remove(&message_id).expect("entry present");
            let mut payload = Vec::new();
            for i in 0..total {
                payload.extend_from_slice(&parts[&i]);
            }
            return Ok(Some(payload));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_reassemble_round_trip() {
        let payload: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        let chunks = fragment(&payload, 42);
        assert_eq!(chunks.len(), 3);

        let mut reassembler = Reassembler::new();
        // Désordre volontaire : le mesh ne garantit pas l'ordre.
        assert!(reassembler.ingest(&chunks[2]).unwrap().is_none());
        assert!(reassembler.ingest(&chunks[0]).unwrap().is_none());
        let done = reassembler.ingest(&chunks[1]).unwrap();
        assert_eq!(done.unwrap(), payload);
    }

    #[test]
    fn rejects_bad_chunks() {
        let mut reassembler = Reassembler::new();
        assert!(reassembler.ingest(&[0u8; 5]).is_err());

        // index >= total : tranche invalide.
        let mut bad = fragment(b"x", 7)[0].clone();
        bad[10] = 9;
        assert!(reassembler.ingest(&bad).is_err());
    }
}
