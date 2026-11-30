//! Passerelle radio LoRa (Meshtastic) : cadrage COBS du flux d'octets vers
//! la radio + réutilisation de la fragmentation mesh (tranches de 200 o).
//!
//! Deux modes de passerelle :
//! - passerelles en flux d'octets (firmwares Dring, radios simples) :
//!   cadrage COBS de ce module ;
//! - passerelles Meshtastic officielles (meshtasticd, série/BLE/TCP) :
//!   protobuf ToRadio/FromRadio, cf. crate::meshtastic (encodage manuel,
//!   passerelle TCP à longueur préfixée).
//!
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

// ---------------------------------------------------------------------------
// Adaptateur natif : radio/passerelle TCP (meshtasticd sur 4403, passerelle
// Dring COBS, ou tout serveur de trames en flux d'octets). Le cadrage est
// identique au flux série : trames COBS délimitées par 0x00.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Radio TCP : trames COBS complètes dans les deux sens.
pub struct TcpRadio {
    stream: TcpStream,
    rx: Vec<u8>,
}

impl TcpRadio {
    /// Connexion bloquante à la passerelle ; le flux passe en non bloquant
    /// (recv() n'attend pas, send() boucle avec micro-sommeil).
    pub fn connect(addr: &str) -> Result<Self, LoraError> {
        let stream = TcpStream::connect(addr).map_err(|e| LoraError::Radio(e.to_string()))?;
        stream.set_nonblocking(true).map_err(|e| LoraError::Radio(e.to_string()))?;
        Ok(Self { stream, rx: Vec::new() })
    }
}

impl LoraRadio for TcpRadio {
    fn send(&mut self, frame: &[u8]) -> Result<(), LoraError> {
        let mut sent = 0;
        while sent < frame.len() {
            match self.stream.write(&frame[sent..]) {
                Ok(0) => return Err(LoraError::Radio("flux fermé".to_string())),
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(LoraError::Radio(e.to_string())),
            }
        }
        Ok(())
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        let mut buf = [0u8; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => return None, // flux fermé
            Ok(n) => self.rx.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return None,
        }
        // Une trame complète = jusqu'au délimiteur (exclu : cobs_decode
        // consomme la trame sans son 0x00 final).
        let pos = self.rx.iter().position(|&b| b == DELIMITER)?;
        let frame: Vec<u8> = self.rx.drain(..=pos).collect();
        Some(frame[..frame.len() - 1].to_vec())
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
            // Même contrat que TcpRadio : trame sans le délimiteur final.
            self.incoming.pop().map(|f| f[..f.len() - 1].to_vec())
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

#[cfg(test)]
mod tcp_radio_tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn tcp_radio_round_trip() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut radio = TcpRadio::connect(&addr.to_string()).expect("connect");
        let mut peer = listener.incoming().next().expect("peer").expect("accept");
        peer.set_nonblocking(true).expect("nonblocking");

        // Client -> passerelle.
        radio.send(&cobs_encode(b"ping-lora")).expect("send");
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut received: Vec<u8> = Vec::new();
        while std::time::Instant::now() < deadline {
            let mut buf = [0u8; 1024];
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("lecture serveur : {e}"),
            }
            if received.contains(&DELIMITER) {
                break;
            }
        }
        assert!(received.contains(&DELIMITER), "trame incomplète");
        let end = received.iter().position(|&b| b == DELIMITER).expect("délimiteur");
        assert_eq!(cobs_decode(&received[..end]).unwrap(), b"ping-lora");

        // Passerelle -> client.
        peer.write_all(&cobs_encode(b"pong")).expect("write");
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut decoded = None;
        while std::time::Instant::now() < deadline {
            if let Some(frame) = radio.recv() {
                decoded = Some(cobs_decode(&frame).expect("decode"));
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(decoded, Some(b"pong".to_vec()));
    }
}
