//! Protocole relais partagé par les transports du binding Android
//! (WebSocket : relay.rs ; QUIC : relay_quic.rs).
//!
//! Mêmes conventions que le client web (clients/web/src/lib/transport/
//! relay.ts) et le serveur Go (backend/internal/relay/handler.go) :
//!   - handshake Noise XX initiateur : premier message [0x20][msg1], msg2
//!     reçu brut, msg3 envoyé brut, puis charge d'identité chiffrée
//!     (pseudonyme éphémère : le relais vérifie la signature anti-MITM
//!     sans rien apprendre de l'identité réelle, sealed sender préservé) ;
//!   - PUT 0x10 / FETCH 0x11 / DELIVER 0x12 ensuite, annuaire de bundles
//!     0x13 / 0x14 / 0x15, chaque charge chiffrée par la session Noise ;
//!   - le contenu reste de toute façon chiffré de bout en bout (Double
//!     Ratchet) : le relais ne voit que des enveloppes opaques.
//!
//! Les constructeurs de trames et les parsers (la surface d'attaque)
//! ne vivent qu'ici : un seul endroit à auditer et à tester, aucun
//! doublon dont l'un des deux dériverait.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::DringError;

pub(crate) type Result<T> = std::result::Result<T, DringError>;

/// Octet de mode Noise (première trame du handshake).
pub(crate) const FRAME_NOISE: u8 = 0x20;
/// Dépose d'une enveloppe (store-and-forward).
pub(crate) const RELAY_PUT: u8 = 0x10;
/// Relevé de la boîte aux lettres.
pub(crate) const RELAY_FETCH: u8 = 0x11;
/// Réponse du relais : enveloppes livrées.
pub(crate) const RELAY_DELIVER: u8 = 0x12;
/// Annuaire de bundles : dépôt (0x13) et lecture (0x14), réponse 0x15.
pub(crate) const FRAME_BUNDLE_PUT: u8 = 0x13;
pub(crate) const FRAME_BUNDLE_GET: u8 = 0x14;
pub(crate) const FRAME_BUNDLE: u8 = 0x15;

/// Période entre deux tours de pompe (pousser les dues + fetch).
pub(crate) const PUMP_PERIOD: Duration = Duration::from_secs(2);
/// Délai d'attente d'une réponse du relais.
pub(crate) const REPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Événements remontés à Kotlin (drain via DringRelay::events ou
/// DringRelayQuic::events).
#[derive(Debug, uniffi::Enum)]
pub enum RelayEvent {
    /// Canal établi (la session Noise XX a abouti).
    Connected { noise: bool },
    /// Canal perdu, reconnexion programmée.
    Disconnected { detail: String },
    /// Enveloppes récupérées de la boîte aux lettres (déchiffrées par le
    /// moteur ; les échecs individuels sont silencieux, comme en P2P).
    Delivered { count: u32 },
    /// Bilan d'un tour de pompe : enveloppes acceptées / refusées.
    Pumped { sent: u32, failed: u32 },
    /// Notre bundle a été déposé dans l'annuaire du relais.
    BundlePublished,
    /// Dépôt refusé (annuaire plein, taille excessive).
    BundleRefused,
    /// Réponse de l'annuaire pour une identité : bundle JSON (vide si
    /// l'identité est inconnue). Le client vérifie la correspondance
    /// de l'identité et les signatures avant d'ajouter le contact.
    BundleFetched { identity: String, bundle: String },
}

/// Commandes Kotlin -> boucle relais.
pub(crate) enum Cmd {
    Pump,
    Shutdown,
    /// Dépose le bundle JSON du moteur dans l'annuaire du relais.
    PublierBundle(Vec<u8>),
    /// Demande le bundle d'une identité à l'annuaire.
    ChercherBundle([u8; 32]),
}

pub(crate) fn maintenant() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// File d'événements bornée (le drain Kotlin ne rate jamais la
/// reconnexion, seulement d'anciens tours de pompe).
pub(crate) fn push(events: &Mutex<VecDeque<RelayEvent>>, evts: Vec<RelayEvent>) {
    if evts.is_empty() {
        return;
    }
    let mut q = events.lock().expect("file d'événements corrompue");
    for event in evts {
        q.push_back(event);
    }
    while q.len() > 256 {
        q.pop_front();
    }
}

/// PUT : [0x10][longueur u32 BE][enveloppe].
pub(crate) fn msg_put(envelope: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(5 + envelope.len());
    msg.push(RELAY_PUT);
    msg.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
    msg.extend_from_slice(envelope);
    msg
}

/// FETCH : [0x11][identité 32 octets].
pub(crate) fn msg_fetch(identity: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(33);
    msg.push(RELAY_FETCH);
    msg.extend_from_slice(identity);
    msg
}

/// Identifiant d'enveloppe : u64 big-endian sur les 8 premiers octets
/// (même convention que le client web).
pub(crate) fn envelope_id(envelope: &[u8]) -> u64 {
    let mut head = [0u8; 8];
    let n = head.len().min(envelope.len());
    head[..n].copy_from_slice(&envelope[..n]);
    u64::from_be_bytes(head)
}

/// DELIVER : [0x12][nombre u32 BE]([longueur u32 BE][enveloppe])...
pub(crate) fn parser_deliver(resp: &[u8]) -> Result<Vec<Vec<u8>>> {
    if resp.len() < 5 || resp[0] != RELAY_DELIVER {
        return Err(DringError::Invalid("réponse relais invalide".into()));
    }
    let count = u32::from_be_bytes([resp[1], resp[2], resp[3], resp[4]]) as usize;
    let mut offset = 5;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if resp.len() < offset + 4 {
            return Err(DringError::Invalid("réponse relais tronquée".into()));
        }
        let len = u32::from_be_bytes([resp[offset], resp[offset + 1], resp[offset + 2], resp[offset + 3]]) as usize;
        offset += 4;
        if resp.len() < offset + len {
            return Err(DringError::Invalid("réponse relais tronquée".into()));
        }
        out.push(resp[offset..offset + len].to_vec());
        offset += len;
    }
    Ok(out)
}

/// BUNDLE_PUT : [0x13][identité 32][longueur u32 BE][bundle JSON].
pub(crate) fn msg_bundle_put(identity: &[u8; 32], bundle: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(37 + bundle.len());
    msg.push(FRAME_BUNDLE_PUT);
    msg.extend_from_slice(identity);
    msg.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
    msg.extend_from_slice(bundle);
    msg
}

/// BUNDLE_GET : [0x14][identité 32].
pub(crate) fn msg_bundle_get(identity: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(33);
    msg.push(FRAME_BUNDLE_GET);
    msg.extend_from_slice(identity);
    msg
}

/// BUNDLE : [0x15][longueur u32 BE][bundle JSON] (longueur 0 = inconnu).
pub(crate) fn parser_bundle(resp: &[u8]) -> Result<Option<String>> {
    if resp.len() < 5 || resp[0] != FRAME_BUNDLE {
        return Err(DringError::Invalid("réponse annuaire invalide".into()));
    }
    let len = u32::from_be_bytes([resp[1], resp[2], resp[3], resp[4]]) as usize;
    if len == 0 {
        return Ok(None);
    }
    if resp.len() < 5 + len {
        return Err(DringError::Invalid("réponse annuaire tronquée".into()));
    }
    String::from_utf8(resp[5..5 + len].to_vec())
        .map(Some)
        .map_err(|_| DringError::Invalid("bundle de l'annuaire non UTF-8".into()))
}

/// Attend une commande pendant `duree` (None = tour de pompe programmé).
pub(crate) async fn attendre(
    cmd_rx: &mut tokio::sync::mpsc::UnboundedReceiver<Cmd>,
    duree: Duration,
) -> Option<Cmd> {
    tokio::time::timeout(duree, cmd_rx.recv()).await.unwrap_or(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_put_et_id_enveloppe() {
        let env = vec![0u8, 0, 0, 0, 0, 0, 0, 0x2a, 1, 2, 3];
        let msg = msg_put(&env);
        assert_eq!(msg[0], RELAY_PUT);
        let len = u32::from_be_bytes([msg[1], msg[2], msg[3], msg[4]]);
        assert_eq!(len as usize, env.len());
        assert_eq!(&msg[5..], &env[..]);
        // Identifiant : u64 big-endian sur les 8 premiers octets.
        assert_eq!(envelope_id(&env), 42);
    }

    #[test]
    fn message_fetch_33_octets() {
        let msg = msg_fetch(&[7u8; 32]);
        assert_eq!(msg.len(), 33);
        assert_eq!(msg[0], RELAY_FETCH);
        assert!(msg[1..].iter().all(|b| *b == 7));
    }

    #[test]
    fn parser_deliver_autour_et_troncature() {
        let env1 = vec![1u8; 10];
        let env2 = vec![2u8; 20];
        let mut frame = vec![RELAY_DELIVER];
        frame.extend_from_slice(&2u32.to_be_bytes());
        for env in [&env1, &env2] {
            frame.extend_from_slice(&(env.len() as u32).to_be_bytes());
            frame.extend_from_slice(env);
        }
        let parse = parser_deliver(&frame).expect("frame valide");
        assert_eq!(parse, vec![env1, env2]);
        // Trame tronquée : refus propre, pas de panique.
        assert!(parser_deliver(&frame[..frame.len() - 5]).is_err());
        assert!(parser_deliver(&[0x99, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn annuaire_messages_et_reponse() {
        let identity = [9u8; 32];
        // PUT : [0x13][identité][longueur][bundle].
        let put = msg_bundle_put(&identity, b"{\"identity\":\"09\"}");
        assert_eq!(put[0], FRAME_BUNDLE_PUT);
        assert_eq!(&put[1..33], &identity[..]);
        let len = u32::from_be_bytes([put[33], put[34], put[35], put[36]]);
        assert_eq!(len as usize, put.len() - 37);
        // GET : [0x14][identité].
        let get = msg_bundle_get(&identity);
        assert_eq!(get.len(), 33);
        assert_eq!(get[0], FRAME_BUNDLE_GET);
        // Réponse : bundle JSON lu ; longueur 0 = identité inconnue.
        let resp = [FRAME_BUNDLE, 0, 0, 0, 0];
        assert_eq!(parser_bundle(&resp).expect("réponse valide"), None);
        let body = b"{\"identity\":\"09\"}".to_vec();
        let mut frame = vec![FRAME_BUNDLE];
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        assert_eq!(
            parser_bundle(&frame).expect("réponse valide"),
            Some(String::from_utf8(body).unwrap())
        );
        // Tronquée : refus propre.
        assert!(parser_bundle(&frame[..frame.len() - 3]).is_err());
    }
}
