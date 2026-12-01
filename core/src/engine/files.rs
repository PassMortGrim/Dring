//! Transfert de fichiers et notes vocales : chunks E2EE pairwise.
//!
//! Un fichier est découpé en chunks (48 Kio par défaut) ; chaque chunk
//! est chiffré séparément par la session Double Ratchet existante (ou
//! X3DH à la première session) et voyage comme une enveloppe opaque de
//! plus. Format du payload (dans le plaintext pairwise) :
//!
//! ```text
//! [0x11][transfer_id 8][total u16 BE][seq u16 BE][mime_len u8][mime]
//! [name_len u8][name][data]
//! ```
//!
//! Les métadonnées (mime, nom) sont répétées sur chaque chunk : un chunk
//! isolé reste auto-descriptif et aucune hypothèse d'ordre n'est faite
//! (les transports BLE/LoRa réordonnent et perdent des tranches). Les
//! notes vocales sont des fichiers audio : la distinction mime/nom est
//! un choix d'affichage du client, pas un format différent.

use std::collections::BTreeMap;

use crate::engine::EngineError;

/// Marqueur de payload de fichier (0x10 = message de groupe).
pub const ATTACHMENT_TAG: u8 = 0x11;
/// Données utiles maximales d'un chunk (hors en-tête et métadonnées).
pub const CHUNK_DATA_MAX: usize = 48 * 1024;
/// Taille maximale d'un fichier (borne mémoire du réassemblage).
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Nombre maximal de chunks par fichier.
pub const MAX_CHUNKS: usize = MAX_FILE_BYTES.div_ceil(CHUNK_DATA_MAX);
/// Longueur maximale du mime et du nom (codée sur 1 octet chacun).
pub const META_MAX: usize = 255;
/// Nombre maximal de transferts simultanés en réception (borne mémoire).
pub const MAX_INCOMING: usize = 32;

/// Un chunk de fichier : métadonnées + données utiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkMeta {
    /// Identifiant de transfert (8 octets aléatoires, côté expéditeur).
    pub transfer_id: [u8; 8],
    /// Nombre total de chunks du fichier.
    pub total: u16,
    /// Index de ce chunk (0..total).
    pub seq: u16,
    /// Type MIME (ex. audio/ogg, application/pdf).
    pub mime: String,
    /// Nom du fichier tel qu'envoyé.
    pub name: String,
    /// Données utiles de ce chunk.
    pub data: Vec<u8>,
}

/// Fichier en cours de réception (chunks en attente de complétion).
#[derive(Clone, Debug)]
pub struct IncomingFile {
    pub transfer_id: [u8; 8],
    pub mime: String,
    pub name: String,
    pub total: u16,
    /// Chunks reçus, indexés par seq (BTreeMap : ordre d'assemblage).
    pub chunks: BTreeMap<u16, Vec<u8>>,
    pub updated_at: u64,
}

impl IncomingFile {
    /// Nombre de chunks reçus.
    pub fn received(&self) -> usize {
        self.chunks.len()
    }

    /// true quand tous les chunks sont là.
    pub fn is_complete(&self) -> bool {
        self.chunks.len() == self.total as usize
    }

    /// Réassemble le fichier (dans l'ordre des seq), sans consommer l'entrée.
    pub fn assemble(&self) -> Vec<u8> {
        self.chunks.values().flatten().cloned().collect()
    }
}

/// Fichier complet reçu, prêt à être remis au client (prise unique).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedFile {
    pub transfer_id: [u8; 8],
    pub sender: [u8; 32],
    pub mime: String,
    pub name: String,
    pub data: Vec<u8>,
    pub received_at: u64,
}

/// Résultat d'un envoi de fichier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentFile {
    /// Identifiant de transfert (à rapprocher des chunks reçus).
    pub transfer_id: [u8; 8],
    /// Nombre de chunks émis (un par enveloppe).
    pub chunks: usize,
}

/// Progression d'un fichier en cours de réception (affichage UI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileProgress {
    pub transfer_id: [u8; 8],
    pub sender: [u8; 32],
    pub mime: String,
    pub name: String,
    pub received: usize,
    pub total: u16,
}

/// Nombre de chunks pour une taille de fichier (au moins 1, même vide).
pub fn chunk_count(len: usize) -> usize {
    len.div_ceil(CHUNK_DATA_MAX).max(1)
}

/// Découpe un fichier en chunks de données utiles maximales.
pub fn split_chunks(bytes: &[u8]) -> Vec<Vec<u8>> {
    (0..chunk_count(bytes.len()))
        .map(|i| {
            let start = i * CHUNK_DATA_MAX;
            let end = ((i + 1) * CHUNK_DATA_MAX).min(bytes.len());
            bytes[start..end].to_vec()
        })
        .collect()
}

/// Sérialise un chunk (métadonnées répétées, auto-descriptif).
pub fn encode_chunk(chunk: &ChunkMeta) -> Vec<u8> {
    let mut out = Vec::with_capacity(15 + chunk.mime.len() + chunk.name.len() + chunk.data.len());
    out.push(ATTACHMENT_TAG);
    out.extend_from_slice(&chunk.transfer_id);
    out.extend_from_slice(&chunk.total.to_be_bytes());
    out.extend_from_slice(&chunk.seq.to_be_bytes());
    out.push(chunk.mime.len() as u8);
    out.extend_from_slice(chunk.mime.as_bytes());
    out.push(chunk.name.len() as u8);
    out.extend_from_slice(chunk.name.as_bytes());
    out.extend_from_slice(&chunk.data);
    out
}

/// Décode et valide un chunk (bornes anti-abus incluses).
pub fn decode_chunk(bytes: &[u8]) -> Result<ChunkMeta, EngineError> {
    if bytes.first() != Some(&ATTACHMENT_TAG) {
        return Err(EngineError::Malformed);
    }
    // 1 + 8 + 2 + 2 + 1 + 1 : en-tête minimal (mime et nom vides exclus).
    if bytes.len() < 15 {
        return Err(EngineError::Malformed);
    }
    let mut transfer_id = [0u8; 8];
    transfer_id.copy_from_slice(&bytes[1..9]);
    let total = u16::from_be_bytes(bytes[9..11].try_into().expect("2 octets"));
    let seq = u16::from_be_bytes(bytes[11..13].try_into().expect("2 octets"));
    if total == 0 || total as usize > MAX_CHUNKS || seq >= total {
        return Err(EngineError::Malformed);
    }
    let mime_len = bytes[13] as usize;
    let mime_start = 14;
    let name_len_pos = mime_start + mime_len;
    let name_len = *bytes.get(name_len_pos).ok_or(EngineError::Malformed)? as usize;
    let name_start = name_len_pos + 1;
    let data_start = name_start + name_len;
    if bytes.len() < data_start {
        return Err(EngineError::Malformed);
    }
    let mime = std::str::from_utf8(&bytes[mime_start..name_len_pos])
        .map_err(|_| EngineError::Malformed)?
        .to_string();
    let name = std::str::from_utf8(&bytes[name_start..data_start])
        .map_err(|_| EngineError::Malformed)?
        .to_string();
    let data = bytes[data_start..].to_vec();
    if data.len() > CHUNK_DATA_MAX {
        return Err(EngineError::Malformed);
    }
    Ok(ChunkMeta {
        transfer_id,
        total,
        seq,
        mime,
        name,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DringEngine;

    fn pair() -> (DringEngine, DringEngine) {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).expect("bundle valide");
        bob.add_contact(alice.bundle()).expect("bundle valide");
        (alice, bob)
    }

    #[test]
    fn chunk_round_trip() {
        let chunk = ChunkMeta {
            transfer_id: [7; 8],
            total: 3,
            seq: 1,
            mime: "audio/ogg".into(),
            name: "note.ogg".into(),
            data: vec![42u8; CHUNK_DATA_MAX],
        };
        assert_eq!(decode_chunk(&encode_chunk(&chunk)).unwrap(), chunk);
    }

    #[test]
    fn rejects_malformed_chunks() {
        let chunk = ChunkMeta {
            transfer_id: [1; 8],
            total: 1,
            seq: 0,
            mime: "text/plain".into(),
            name: "a.txt".into(),
            data: b"salut".to_vec(),
        };
        let bytes = encode_chunk(&chunk);
        // Tronqué, mauvais marqueur, seq hors bornes, données trop grandes.
        assert!(matches!(decode_chunk(&bytes[..10]), Err(EngineError::Malformed)));
        assert!(matches!(decode_chunk(&[0x10, 0, 0]), Err(EngineError::Malformed)));
        let mut bad = chunk.clone();
        bad.seq = 5;
        bad.total = 3;
        assert!(matches!(decode_chunk(&encode_chunk(&bad)), Err(EngineError::Malformed)));
        let mut big = chunk;
        big.data = vec![0u8; CHUNK_DATA_MAX + 1];
        assert!(matches!(decode_chunk(&encode_chunk(&big)), Err(EngineError::Malformed)));
    }

    #[test]
    fn file_round_trip_in_order() {
        let (mut alice, mut bob) = pair();
        let data: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
        let sent = alice
            .send_file(&bob.identity(), "application/octet-stream", "donnees.bin", &data, 1000)
            .unwrap();
        assert!(sent.chunks >= 3);
        let envelopes = alice.transmissions_due(1000);
        assert_eq!(envelopes.len(), sent.chunks);
        for envelope in &envelopes {
            bob.receive(envelope, 1000).unwrap();
        }
        assert!(bob.incoming_files().is_empty());
        let done = bob.take_completed_files();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].data, data);
        assert_eq!(done[0].mime, "application/octet-stream");
        assert_eq!(done[0].name, "donnees.bin");
        assert_eq!(done[0].sender, alice.identity());
        // Prise unique : rien une fois consommé.
        assert!(bob.take_completed_files().is_empty());
    }

    #[test]
    fn file_too_large_rejected() {
        let (mut alice, bob) = pair();
        let big = vec![0u8; MAX_FILE_BYTES + 1];
        assert!(matches!(
            alice.send_file(&bob.identity(), "a/b", "big.bin", &big, 1000),
            Err(EngineError::FileTooLarge { .. })
        ));
        assert!(alice.transmissions_due(1000).is_empty());
    }

    #[test]
    fn voice_note_is_audio_attachment() {
        let (mut alice, mut bob) = pair();
        let ogg: Vec<u8> = (0..50_000usize).map(|i| (i % 7) as u8).collect();
        let sent = alice
            .send_voice_note(&bob.identity(), &ogg, 4200, 1000)
            .unwrap();
        assert!(sent.chunks >= 2);
        for envelope in alice.transmissions_due(1000) {
            bob.receive(&envelope, 1000).unwrap();
        }
        let done = bob.take_completed_files();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].mime, "audio/ogg");
        assert!(done[0].name.contains("4200ms"));
        assert!(done[0].name.ends_with(".ogg"));
        assert_eq!(done[0].data, ogg);
    }

    #[test]
    fn duplicate_chunk_ignored() {
        // Une re-transmission transport recrée un chiffré neuf : la dédup
        // se fait sur (expéditeur, transfert, seq), pas sur l'enveloppe.
        let (alice, mut bob) = pair();
        let chunk = |seq: u16| {
            encode_chunk(&ChunkMeta {
                transfer_id: [7u8; 8],
                total: 3,
                seq,
                mime: "text/plain".to_string(),
                name: "doublon.txt".to_string(),
                data: vec![9u8; 10],
            })
        };
        // Le même chunk livré deux fois ne compte qu'une fois (idempotent).
        bob.handle_file_chunk(alice.identity(), &chunk(1), 1000).unwrap();
        bob.handle_file_chunk(alice.identity(), &chunk(1), 1000).unwrap();
        assert_eq!(bob.incoming_files()[0].received, 1);
        // Les chunks manquants complètent le fichier une seule fois.
        bob.handle_file_chunk(alice.identity(), &chunk(0), 1000).unwrap();
        bob.handle_file_chunk(alice.identity(), &chunk(2), 1000).unwrap();
        assert!(bob.incoming_files().is_empty());
        assert_eq!(bob.take_completed_files().len(), 1);
    }
}
