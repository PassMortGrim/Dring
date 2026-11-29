//! Encodage protobuf minimal pour Meshtastic (v2) : messages ToRadio et
//! FromRadio portant un MeshPacket avec payload Data (portnum applicatif).
//!
//! Sous-ensemble strictement nécessaire au transport d'enveloppes E2EE
//! opaques : encodage/décodage écrits à la main (varint, longueur-préfixé,
//! fixed32), sans génération de code, couverts par des tests aller-retour.
//! Les champs inconnus sont sautés (compatibilité avec les firmwares
//! futurs). Pour les passerelles en flux TCP (meshtasticd, port 4403),
//! chaque protobuf est préfixé de sa longueur (u32 big endian) :
//! cf. [gateway].

/// Portnum applicatif privé (Meshtastic : PRIVATE_APP = 256).
pub const PORTNUM_PRIVATE_APP: u32 = 256;

/// Payload maximal d'un MeshPacket (mesh LoRa ~237 o utiles, marge de garde).
pub const MESH_PACKET_PAYLOAD_MAX: usize = 233;

#[derive(Debug, thiserror::Error)]
pub enum MeshtasticError {
    #[error("protobuf tronqué")]
    Truncated,
    #[error("wire type inattendu (champ {field})")]
    UnexpectedWireType { field: u32 },
    #[error("payload trop grand pour un MeshPacket (max {max} octets)")]
    PayloadTooLarge { max: usize },
    #[error("passerelle : {0}")]
    Adapter(String),
}

const WIRE_VARINT: u64 = 0;
const WIRE_FIXED64: u64 = 1;
const WIRE_LEN: u64 = 2;
const WIRE_FIXED32: u64 = 5;

fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decode_varint(data: &[u8], pos: &mut usize) -> Result<u64, MeshtasticError> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *data.get(*pos).ok_or(MeshtasticError::Truncated)?;
        *pos += 1;
        result |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(MeshtasticError::Truncated);
        }
    }
}

fn encode_key(out: &mut Vec<u8>, field: u32, wire_type: u64) {
    encode_varint(out, ((field as u64) << 3) | wire_type);
}

fn encode_len_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    encode_key(out, field, WIRE_LEN);
    encode_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn encode_fixed32(out: &mut Vec<u8>, field: u32, value: u32) {
    encode_key(out, field, WIRE_FIXED32);
    out.extend_from_slice(&value.to_le_bytes());
}

fn read_fixed32(data: &[u8], pos: &mut usize) -> Result<u32, MeshtasticError> {
    if *pos + 4 > data.len() {
        return Err(MeshtasticError::Truncated);
    }
    let value = u32::from_le_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
    *pos += 4;
    Ok(value)
}

/// Saut d'un champ inconnu (tous wire types standards).
fn skip_field(data: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), MeshtasticError> {
    match wire_type {
        WIRE_VARINT => {
            decode_varint(data, pos)?;
        }
        WIRE_FIXED64 => {
            if *pos + 8 > data.len() {
                return Err(MeshtasticError::Truncated);
            }
            *pos += 8;
        }
        WIRE_LEN => {
            let len = decode_varint(data, pos)? as usize;
            if *pos + len > data.len() {
                return Err(MeshtasticError::Truncated);
            }
            *pos += len;
        }
        WIRE_FIXED32 => {
            if *pos + 4 > data.len() {
                return Err(MeshtasticError::Truncated);
            }
            *pos += 4;
        }
        _ => return Err(MeshtasticError::UnexpectedWireType { field: 0 }),
    }
    Ok(())
}

/// Payload applicatif Data (portnum + octets : enveloppe E2EE opaque).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshData {
    pub portnum: u32,
    pub payload: Vec<u8>,
}

fn encode_data(out: &mut Vec<u8>, data: &MeshData) {
    encode_key(out, 1, WIRE_VARINT);
    encode_varint(out, data.portnum as u64);
    encode_len_field(out, 2, &data.payload);
}

fn decode_data(bytes: &[u8]) -> Result<MeshData, MeshtasticError> {
    let mut portnum = 0u32;
    let mut payload = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let key = decode_varint(bytes, &mut pos)?;
        let field = (key >> 3) as u32;
        let wire = key & 0x7;
        match (field, wire) {
            (1, WIRE_VARINT) => portnum = decode_varint(bytes, &mut pos)? as u32,
            (2, WIRE_LEN) => {
                let len = decode_varint(bytes, &mut pos)? as usize;
                if pos + len > bytes.len() {
                    return Err(MeshtasticError::Truncated);
                }
                payload = bytes[pos..pos + len].to_vec();
                pos += len;
            }
            (_, wire) => skip_field(bytes, &mut pos, wire)?,
        }
    }
    Ok(MeshData { portnum, payload })
}

/// MeshPacket : en-tête de routage mesh + payload (variant Data ici).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshPacket {
    /// Émetteur (identifiant radio 32 bits).
    pub from: u32,
    /// Destinataire (0xFFFFFFFF : diffusion).
    pub to: u32,
    /// Index de canal (0 par défaut).
    pub channel: u32,
    /// Identifiant de paquet (déduplication mesh).
    pub id: u32,
    /// Sauts restants (3 par défaut).
    pub hop_limit: u8,
    /// Payload décodé (Data) ; None si le paquet porte un autre variant.
    pub data: Option<MeshData>,
}

impl MeshPacket {
    /// Destinataire diffusion (Meshtastic : 0xFFFFFFFF).
    pub const BROADCAST: u32 = 0xFFFF_FFFF;

    fn encode(&self, out: &mut Vec<u8>) {
        encode_fixed32(out, 1, self.from);
        encode_fixed32(out, 2, self.to);
        encode_key(out, 3, WIRE_VARINT);
        encode_varint(out, self.channel as u64);
        if let Some(data) = &self.data {
            let mut sub = Vec::new();
            encode_data(&mut sub, data);
            encode_len_field(out, 4, &sub);
        }
        encode_fixed32(out, 7, self.id);
        encode_key(out, 10, WIRE_VARINT);
        encode_varint(out, self.hop_limit as u64);
    }

    fn decode(bytes: &[u8]) -> Result<Self, MeshtasticError> {
        let mut packet = Self {
            from: 0,
            to: Self::BROADCAST,
            channel: 0,
            id: 0,
            hop_limit: 3,
            data: None,
        };
        let mut pos = 0;
        while pos < bytes.len() {
            let key = decode_varint(bytes, &mut pos)?;
            let field = (key >> 3) as u32;
            let wire = key & 0x7;
            match (field, wire) {
                (1, WIRE_FIXED32) => packet.from = read_fixed32(bytes, &mut pos)?,
                (2, WIRE_FIXED32) => packet.to = read_fixed32(bytes, &mut pos)?,
                (3, WIRE_VARINT) => packet.channel = decode_varint(bytes, &mut pos)? as u32,
                (4, WIRE_LEN) => {
                    let len = decode_varint(bytes, &mut pos)? as usize;
                    if pos + len > bytes.len() {
                        return Err(MeshtasticError::Truncated);
                    }
                    packet.data = Some(decode_data(&bytes[pos..pos + len])?);
                    pos += len;
                }
                (7, WIRE_FIXED32) => packet.id = read_fixed32(bytes, &mut pos)?,
                (10, WIRE_VARINT) => packet.hop_limit = decode_varint(bytes, &mut pos)? as u8,
                (_, wire) => skip_field(bytes, &mut pos, wire)?,
            }
        }
        Ok(packet)
    }
}

/// Encode un paquet applicatif en ToRadio prêt pour la passerelle
/// (ToRadio.packet = 1).
pub fn encode_to_radio_packet(packet: &MeshPacket) -> Result<Vec<u8>, MeshtasticError> {
    if let Some(data) = &packet.data {
        if data.payload.len() > MESH_PACKET_PAYLOAD_MAX {
            return Err(MeshtasticError::PayloadTooLarge { max: MESH_PACKET_PAYLOAD_MAX });
        }
    }
    let mut packet_bytes = Vec::new();
    packet.encode(&mut packet_bytes);
    let mut out = Vec::new();
    encode_len_field(&mut out, 1, &packet_bytes);
    Ok(out)
}

/// Encode un paquet applicatif en FromRadio (passerelles qui réinjectent
/// un paquet mesh local, tests) (FromRadio.packet = 1).
pub fn encode_from_radio_packet(packet: &MeshPacket) -> Vec<u8> {
    let mut packet_bytes = Vec::new();
    packet.encode(&mut packet_bytes);
    let mut out = Vec::new();
    encode_len_field(&mut out, 1, &packet_bytes);
    out
}

/// Décode un FromRadio et extrait le MeshPacket porté, s'il y en a un.
pub fn decode_from_radio(bytes: &[u8]) -> Result<Option<MeshPacket>, MeshtasticError> {
    let mut pos = 0;
    while pos < bytes.len() {
        let key = decode_varint(bytes, &mut pos)?;
        let field = (key >> 3) as u32;
        let wire = key & 0x7;
        if field == 1 && wire == WIRE_LEN {
            let len = decode_varint(bytes, &mut pos)? as usize;
            if pos + len > bytes.len() {
                return Err(MeshtasticError::Truncated);
            }
            return Ok(Some(MeshPacket::decode(&bytes[pos..pos + len])?));
        }
        skip_field(bytes, &mut pos, wire)?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MeshPacket {
        MeshPacket {
            from: 0x1122_3344,
            to: MeshPacket::BROADCAST,
            channel: 0,
            id: 0xCAFE_BABE,
            hop_limit: 3,
            data: Some(MeshData {
                portnum: PORTNUM_PRIVATE_APP,
                payload: b"enveloppe-e2ee-opaque".to_vec(),
            }),
        }
    }

    #[test]
    fn to_radio_round_trip() {
        let bytes = encode_to_radio_packet(&sample()).expect("encode");
        let packet = decode_from_radio(&bytes).expect("decode").expect("paquet");
        assert_eq!(packet, sample());
    }

    #[test]
    fn from_radio_round_trip_and_degraded_packets() {
        let bytes = encode_from_radio_packet(&sample());
        assert_eq!(decode_from_radio(&bytes).expect("decode"), Some(sample()));
        // Paquet sans payload Data : décodage sans erreur, data = None.
        let empty = MeshPacket { data: None, ..sample() };
        assert_eq!(
            decode_from_radio(&encode_from_radio_packet(&empty)).expect("decode"),
            Some(empty)
        );
        // Trames tronquées : erreur, pas de panique.
        assert!(decode_from_radio(&bytes[..bytes.len() - 2]).is_err());
    }

    #[test]
    fn payload_too_large_rejected() {
        let mut packet = sample();
        packet.data = Some(MeshData {
            portnum: PORTNUM_PRIVATE_APP,
            payload: vec![0u8; MESH_PACKET_PAYLOAD_MAX + 1],
        });
        assert!(matches!(
            encode_to_radio_packet(&packet),
            Err(MeshtasticError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn varint_edge_values() {
        for value in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut out = Vec::new();
            encode_varint(&mut out, value);
            let mut pos = 0;
            assert_eq!(decode_varint(&out, &mut pos).expect("varint"), value);
            assert_eq!(pos, out.len());
        }
    }
}

// ---------------------------------------------------------------------------
// Passerelle TCP (meshtasticd : port 4403) : chaque protobuf est préfixé de
// sa longueur (u32 big endian). Couche réseau native uniquement.

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod gateway {
    use super::*;
    use crate::transport::mesh;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    /// Limite de garde d'une trame passerelle (resynchronisation au-delà).
    const FRAME_MAX: usize = 65536;

    /// Radio Meshtastic en flux TCP : trames longueur-préfixées, contenu
    /// protobuf ToRadio/FromRadio.
    pub struct TcpGatewayRadio {
        stream: TcpStream,
        rx: Vec<u8>,
    }

    impl TcpGatewayRadio {
        /// Connexion bloquante ; le flux passe en non bloquant (recv n'attend
        /// pas, send boucle avec micro-sommeil).
        pub fn connect(addr: &str) -> Result<Self, MeshtasticError> {
            let stream =
                TcpStream::connect(addr).map_err(|e| MeshtasticError::Adapter(e.to_string()))?;
            stream
                .set_nonblocking(true)
                .map_err(|e| MeshtasticError::Adapter(e.to_string()))?;
            Ok(Self { stream, rx: Vec::new() })
        }

        fn fill(&mut self) -> bool {
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    self.rx.extend_from_slice(&buf[..n]);
                    true
                }
            }
        }

        /// Prochain protobuf complet reçu, si disponible.
        pub fn recv_packet(&mut self) -> Option<Vec<u8>> {
            self.fill();
            if self.rx.len() < 4 {
                return None;
            }
            let len =
                u32::from_be_bytes([self.rx[0], self.rx[1], self.rx[2], self.rx[3]]) as usize;
            if len == 0 || len > FRAME_MAX {
                // En-tête illisible : jeté, on resynchronise au flot.
                self.rx.drain(..4);
                return None;
            }
            if self.rx.len() < 4 + len {
                return None;
            }
            let frame: Vec<u8> = self.rx.drain(..4 + len).collect();
            Some(frame[4..].to_vec())
        }

        /// Envoie un protobuf vers la passerelle (longueur-préfixé).
        pub fn send_packet(&mut self, packet: &[u8]) -> Result<(), MeshtasticError> {
            let mut frame = Vec::with_capacity(4 + packet.len());
            frame.extend_from_slice(&(packet.len() as u32).to_be_bytes());
            frame.extend_from_slice(packet);
            let mut sent = 0;
            while sent < frame.len() {
                match self.stream.write(&frame[sent..]) {
                    Ok(0) => return Err(MeshtasticError::Adapter("flux fermé".to_string())),
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(MeshtasticError::Adapter(e.to_string())),
                }
            }
            Ok(())
        }
    }

    /// Session passerelle Meshtastic : enveloppes E2EE <-> MeshPacket(s).
    /// Payload <= 233 o en un paquet ; au-delà, fragmentation mesh
    /// (crate::transport::mesh) à travers plusieurs paquets.
    pub struct MeshtasticSession {
        radio: TcpGatewayRadio,
        reassembler: mesh::Reassembler,
        from: u32,
        to: u32,
        next_id: u64,
    }

    impl MeshtasticSession {
        pub fn new(radio: TcpGatewayRadio, from: u32, to: u32) -> Self {
            Self {
                radio,
                reassembler: mesh::Reassembler::new(),
                from,
                to,
                next_id: 0,
            }
        }

        /// Envoie un payload (enveloppe E2EE) par la passerelle.
        pub fn send(&mut self, payload: &[u8]) -> Result<(), MeshtasticError> {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            let chunks = mesh::fragment(payload, id);
            for (index, chunk) in chunks.iter().enumerate() {
                let packet = MeshPacket {
                    from: self.from,
                    to: self.to,
                    channel: 0,
                    id: (id as u32).wrapping_add(index as u32),
                    hop_limit: 3,
                    data: Some(MeshData {
                        portnum: PORTNUM_PRIVATE_APP,
                        payload: chunk.clone(),
                    }),
                };
                self.radio.send_packet(&encode_to_radio_packet(&packet)?)?;
            }
            Ok(())
        }

        /// Draine les paquets passerelle ; Some(payload) quand un message
        /// (ou un fragment complétant un message) est disponible.
        pub fn poll(&mut self) -> Option<Vec<u8>> {
            while let Some(bytes) = self.radio.recv_packet() {
                let Ok(Some(packet)) = decode_from_radio(&bytes) else { continue };
                let Some(data) = packet.data else { continue };
                if data.portnum != PORTNUM_PRIVATE_APP {
                    continue;
                }
                if let Ok(Some(payload)) = self.reassembler.ingest(&data.payload) {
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
        fn tcp_gateway_round_trip() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let mut radio = TcpGatewayRadio::connect(&addr.to_string()).expect("connect");
            let mut peer = listener.incoming().next().expect("peer").expect("accept");
            peer.set_nonblocking(true).expect("nonblocking");

            // Hôte -> passerelle : un ToRadio longueur-préfixé.
            let packet = MeshPacket {
                from: 0x0102_0304,
                to: MeshPacket::BROADCAST,
                channel: 0,
                id: 42,
                hop_limit: 3,
                data: Some(MeshData {
                    portnum: PORTNUM_PRIVATE_APP,
                    payload: b"ping-mesh".to_vec(),
                }),
            };
            radio
                .send_packet(&encode_to_radio_packet(&packet).expect("encode"))
                .expect("send");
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
                    Err(e) => panic!("lecture passerelle : {e}"),
                }
                if received.len() >= 4 {
                    let len = u32::from_be_bytes([
                        received[0], received[1], received[2], received[3],
                    ]) as usize;
                    if received.len() >= 4 + len {
                        break;
                    }
                }
            }
            assert!(received.len() >= 4, "trame incomplète");
            let decoded = decode_from_radio(&received[4..])
                .expect("decode")
                .expect("paquet");
            assert_eq!(decoded, packet);

            // Passerelle -> hôte : un FromRadio longueur-préfixé.
            let reply = encode_from_radio_packet(&packet);
            let mut frame = (reply.len() as u32).to_be_bytes().to_vec();
            frame.extend_from_slice(&reply);
            peer.write_all(&frame).expect("write");
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let mut got = None;
            while std::time::Instant::now() < deadline {
                if let Some(bytes) = radio.recv_packet() {
                    got = decode_from_radio(&bytes).expect("decode");
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(got, Some(packet));
        }
    }
}
