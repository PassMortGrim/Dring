//! Passerelle radio LoRa (Meshtastic) : cadrage COBS du flux d'octets vers
//! la radio + réutilisation de la fragmentation mesh (tranches de 200 o).
//!
//! Les passerelles Meshtastic officielles parlent protobuf (ToRadio/
//! FromRadio) sur série/BLE/TCP : l'intégration protobuf native reste un
//! TODO. Ce cadrage COBS générique convient aux radios en flux d'octets
//! (firmwares Dring, futurs codecs) et reste testable hors matériel.
//! Le flux transporté reste une enveloppe E2EE opaque.

use crate::transport::mesh;

/// Délimiteur COBS en fin de trame.
pub const DELIMITER: u8 = 0x00;

#[derive(Debug, thiserror::Error)]
pub enum LoraError {
    #[error("invalid frame (COBS)")]
    InvalidFrame,
    #[error("radio error: {0}")]
    Radio(String),
}

/// Radio en flux d'octets (série/TCP vers une passerelle, futur firmware).
pub trait LoraRadio {
    /// Envoie une trame encodée COBS (délimiteur inclus).
    fn send(&mut self, frame: &[u8]) -> Result<(), LoraError>;
    /// Prochaine trame brute reçue (délimitée par 0x00), si disponible.
    fn recv(&mut self) -> Option<Vec<u8>>;
}

/// Encodage COBS : aucun 0x00 dans la trame, délimiteur unique en fin.
/// Overhead : 1 octet par bloc de 254 octets au plus.
pub fn cobs_encode(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len() + data.len() / 254 + 2);
    let mut code_index = out.len();
    out.push(0); // place du code du premier bloc
    let mut code = 1u8;
    for &byte in data {
        if byte == DELIMITER {
            out[code_index] = code;
            code_index = out.len();
            out.push(0);
            code = 1;
        } else {
            out.push(byte);
            code += 1;
            if code == 0xFF {
                out[code_index] = 0xFF;
                code_index = out.len();
                out.push(0);
                code = 1;
            }
        }
    }
    out[code_index] = code;
    out.push(DELIMITER);
    out
}

/// Décodage COBS d'une trame (délimiteur final exclu).
pub fn cobs_decode(frame: &[u8]) -> Result<Vec<u8>, LoraError> {
    let mut out: Vec<u8> = Vec::with_capacity(frame.len());
    let mut i = 0;
    while i < frame.len() {
        let code = frame[i] as usize;
        i += 1;
        if code == 0 || i + code - 1 > frame.len() {
            return Err(LoraError::InvalidFrame);
        }
        out.extend_from_slice(&frame[i..i + code - 1]);
        i += code - 1;
        if code < 0xFF && i < frame.len() {
            out.push(DELIMITER);
        }
    }
    Ok(out)
}

/// Session LoRa : fragmente (mesh 200 o), encode COBS, envoie ; à la
/// réception, décode et réassemble. Aucune hypothèse d'ordre ni de
/// fiabilité (caractéristiques du mesh radio).
pub struct LoraSession<R: LoraRadio> {
    radio: R,
    reassembler: mesh::Reassembler,
    next_id: u64,
}

impl<R: LoraRadio> LoraSession<R> {
    pub fn new(radio: R) -> Self {
        Self { radio, reassembler: mesh::Reassembler::new(), next_id: 0 }
    }

    /// Envoie un payload (enveloppe E2EE) par la radio.
    pub fn send(&mut self, payload: &[u8]) -> Result<(), LoraError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        for chunk in mesh::fragment(payload, id) {
            let frame = cobs_encode(&chunk);
            self.radio.send(&frame)?;
        }
        Ok(())
    }

    /// Draine les trames radio ; Some(payload) si un message est complet.
    pub fn poll(&mut self) -> Option<Vec<u8>> {
        while let Some(frame) = self.radio.recv() {
            let Ok(chunk) = cobs_decode(&frame) else { continue };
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

    #[test]
    fn cobs_round_trip_with_zeros() {
        for payload in [
            vec![],
            vec![0u8; 16],
            (0..700u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
            vec![0xFF, 0x00, 0xFF, 0x00, 0x01],
        ] {
            let frame = cobs_encode(&payload);
            // Aucun 0x00 dans la trame, délimiteur final unique.
            assert_eq!(frame.last().copied(), Some(DELIMITER));
            assert!(!frame[..frame.len() - 1].contains(&DELIMITER));
            assert_eq!(cobs_decode(&frame[..frame.len() - 1]).unwrap(), payload);
        }
    }

    #[test]
    fn cobs_rejects_corrupted_frames() {
        assert!(cobs_decode(&[0x00, 0x01]).is_err()); // code nul
        assert!(cobs_decode(&[0x05, 0x01, 0x02]).is_err()); // code trop long
    }

    struct LoopRadio {
        incoming: Vec<Vec<u8>>,
        outgoing: Vec<Vec<u8>>,
    }

    impl LoraRadio for LoopRadio {
        fn send(&mut self, frame: &[u8]) -> Result<(), LoraError> {
            self.outgoing.push(frame.to_vec());
            Ok(())
        }
        fn recv(&mut self) -> Option<Vec<u8>> {
            self.incoming.pop()
        }
    }

    #[test]
    fn lora_round_trip_multi_chunk() {
        let payload: Vec<u8> = (0..600u32).map(|i| (i % 253) as u8).collect();
        let a_to_b = Vec::new();
        let b_to_a = Vec::new();
        let mut alice = LoraSession::new(LoopRadio { incoming: b_to_a, outgoing: a_to_b });
        let mut bob = LoraSession::new(LoopRadio { incoming: alice.radio.outgoing.clone(), outgoing: Vec::new() });

        alice.send(&payload).expect("envoi LoRa");
        // Tranches livrées dans le désordre (pile) : le réassemblage tient.
        bob.radio.incoming = alice.radio.outgoing.clone();
        assert_eq!(bob.poll(), Some(payload));
    }
}
