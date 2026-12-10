//! Transport relais (WebSocket + Noise XX) du binding Android.
//!
//! Même protocole que le client web (clients/web/src/lib/transport/relay.ts)
//! et le serveur Go (backend/internal/relay/handler.go) :
//!   - handshake Noise XX initiateur : premier message [0x20][msg1], msg2
//!     reçu brut, msg3 envoyé brut, puis charge d'identité chiffrée
//!     (pseudonyme éphémère : le relais vérifie la signature anti-MITM
//!     sans rien apprendre de l'identité réelle, sealed sender préservé) ;
//!   - PUT 0x10 / FETCH 0x11 / DELIVER 0x12 ensuite, chaque trame
//!     chiffrée par la session Noise ;
//!   - le contenu reste de toute façon chiffré de bout en bout (Double
//!     Ratchet) : le relais ne voit que des enveloppes opaques.
//!
//! Kotlin pilote par commandes et draine les événements (même modèle que
//! DringP2p, pas de callbacks) ; la boucle pousse automatiquement les
//! enveloppes dues (transmissions_due -> PUT -> mark_sent/mark_failed) et
//! relève la boîte aux lettres (FETCH -> engine.receive).
//!
//! Feature cargo `relay` : Android uniquement, jamais iOS (rustls tire
//! ring, qui exige xcrun en cross-compilation depuis Linux).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dring_core::crypto::keys;
use dring_core::noise_session::{NoiseHandshake, NoiseSession};
use futures::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::{hex, unhex32, DringEngine, DringError};

type Result<T> = std::result::Result<T, DringError>;

/// Octet de mode Noise (première trame du handshake).
const FRAME_NOISE: u8 = 0x20;
/// Dépose d'une enveloppe (store-and-forward).
const RELAY_PUT: u8 = 0x10;
/// Relevé de la boîte aux lettres.
const RELAY_FETCH: u8 = 0x11;
/// Annuaire de bundles : dépôt (0x13) et lecture (0x14), réponse 0x15.
const FrameBundlePut: u8 = 0x13;
const FrameBundleGet: u8 = 0x14;
const FrameBundle: u8 = 0x15;
/// Réponse du relais : enveloppes livrées.
const RELAY_DELIVER: u8 = 0x12;

/// Période entre deux tours de pompe (pousser les dues + fetch).
const PUMP_PERIOD: Duration = Duration::from_secs(2);
/// Délai d'attente d'une réponse du relais.
const REPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Événements remontés à Kotlin (drain via [DringRelay::events]).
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
enum Cmd {
    Pump,
    Shutdown,
    /// Dépose le bundle JSON du moteur dans l'annuaire du relais.
    PublierBundle(Vec<u8>),
    /// Demande le bundle d'une identité à l'annuaire.
    ChercherBundle([u8; 32]),
}

fn maintenant() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn push(events: &Mutex<VecDeque<RelayEvent>>, evts: Vec<RelayEvent>) {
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
fn msg_put(envelope: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(5 + envelope.len());
    msg.push(RELAY_PUT);
    msg.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
    msg.extend_from_slice(envelope);
    msg
}

/// FETCH : [0x11][identité 32 octets].
fn msg_fetch(identity: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(33);
    msg.push(RELAY_FETCH);
    msg.extend_from_slice(identity);
    msg
}

/// Identifiant d'enveloppe : u64 big-endian sur les 8 premiers octets
/// (même convention que le client web).
fn envelope_id(envelope: &[u8]) -> u64 {
    let mut head = [0u8; 8];
    let n = head.len().min(envelope.len());
    head[..n].copy_from_slice(&envelope[..n]);
    u64::from_be_bytes(head)
}

/// DELIVER : [0x12][nombre u32 BE]([longueur u32 BE][enveloppe])...
fn parser_deliver(resp: &[u8]) -> Result<Vec<Vec<u8>>> {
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
fn msg_bundle_put(identity: &[u8; 32], bundle: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(37 + bundle.len());
    msg.push(FrameBundlePut);
    msg.extend_from_slice(identity);
    msg.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
    msg.extend_from_slice(bundle);
    msg
}

/// BUNDLE_GET : [0x14][identité 32].
fn msg_bundle_get(identity: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(33);
    msg.push(FrameBundleGet);
    msg.extend_from_slice(identity);
    msg
}

/// BUNDLE : [0x15][longueur u32 BE][bundle JSON] (longueur 0 = inconnu).
fn parser_bundle(resp: &[u8]) -> Result<Option<String>> {
    if resp.len() < 5 || resp[0] != FrameBundle {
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

type WsStream = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

async fn ecrire(ws: &mut WsStream, data: Vec<u8>) -> Result<()> {
    ws.send(Message::Binary(data))
        .await
        .map_err(|e| DringError::Invalid(format!("relais : écriture impossible ({e})")))
}

/// Lit la prochaine trame binaire (handshake ou réponse), avec délai.
async fn lire(ws: &mut WsStream) -> Result<Vec<u8>> {
    let message = tokio::time::timeout(REPONSE_TIMEOUT, ws.next())
        .await
        .map_err(|_| DringError::Invalid("relais sans réponse".into()))?
        .ok_or_else(|| DringError::Invalid("relais fermé".into()))?
        .map_err(|e| DringError::Invalid(format!("relais : lecture impossible ({e})")))?;
    match message {
        Message::Binary(data) => Ok(data),
        other => Err(DringError::Invalid(format!(
            "relais : trame inattendue ({other:?})"
        ))),
    }
}

/// Handshake Noise XX (initiateur) + liaison d'identité ; renvoie la
/// session chiffrée. Échoue si l'épinglage ne correspond pas.
async fn poignee_de_main(
    ws: &mut WsStream,
    identity_secret: &[u8; 32],
    dh_secret: &[u8; 32],
    pin: Option<[u8; 32]>,
) -> Result<NoiseSession> {
    // Pseudonyme éphémère : les secrets du moteur servent d'identité de
    // connexion (comme côté web), la liaison Ed25519 <-> Noise est
    // vérifiée par le relais avant toute requête.
    let identity = keys::IdentityKeyPair::from_secret(*identity_secret);
    let mut hs = NoiseHandshake::initiator(identity, *dh_secret)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    let msg1 = hs
        .next_write()
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?
        .ok_or_else(|| DringError::Invalid("noise : msg1 attendu".into()))?;
    let mut premier = Vec::with_capacity(1 + msg1.len());
    premier.push(FRAME_NOISE);
    premier.extend_from_slice(&msg1);
    ecrire(ws, premier).await?;
    let msg2 = lire(ws).await?;
    hs.read(&msg2)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    if let Some(msg3) = hs
        .next_write()
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?
    {
        ecrire(ws, msg3).await?;
    }
    let mut session = hs
        .into_session()
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    if let Some(pin) = pin {
        if session.remote_static() != pin {
            return Err(DringError::Invalid(
                "clé du relais différente de celle épinglée (MITM ?)".into(),
            ));
        }
    }
    let charge = session.identity_payload();
    let chiffre = session
        .encrypt(&charge)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    ecrire(ws, chiffre).await?;
    Ok(session)
}

/// Échange requête/réponse chiffré par la session Noise.
async fn echanger(
    ws: &mut WsStream,
    session: &mut NoiseSession,
    msg: Vec<u8>,
) -> Result<Vec<u8>> {
    let chiffre = session
        .encrypt(&msg)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    ecrire(ws, chiffre).await?;
    let reponse = lire(ws).await?;
    session
        .decrypt(&reponse)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))
}

/// Un tour de pompe : pousser les enveloppes dues, puis relever la
/// boîte aux lettres. Les échecs individuels de déchiffrement à la
/// réception sont silencieux (rejeu, pas pour moi), comme côté P2P.
async fn pomper(
    engine: &DringEngine,
    ws: &mut WsStream,
    session: &mut NoiseSession,
    events: &Arc<Mutex<VecDeque<RelayEvent>>>,
) -> Result<()> {
    let now = maintenant();
    let dues = engine.transmissions_due(now);
    let mut sent = 0u32;
    let mut failed = 0u32;
    for envelope in dues {
        let id = envelope_id(&envelope);
        let accepte = {
            let ack = echanger(ws, session, msg_put(&envelope)).await?;
            ack.len() == 1 && ack[0] == 1
        };
        if accepte {
            engine.mark_sent(id);
            sent += 1;
        } else {
            engine.mark_failed(id, now);
            failed += 1;
        }
    }
    if sent + failed > 0 {
        push(events, vec![RelayEvent::Pumped { sent, failed }]);
    }
    let identity = unhex32(&engine.identity())?;
    let reponse = echanger(ws, session, msg_fetch(&identity)).await?;
    let enveloppes = parser_deliver(&reponse)?;
    let count = enveloppes.len() as u32;
    if count > 0 {
        for envelope in enveloppes {
            // Rejeu / enveloppe non destinée à ce moteur : silencieux.
            let _ = engine.receive(envelope, maintenant());
        }
        push(events, vec![RelayEvent::Delivered { count }]);
    }
    Ok(())
}

/// Attend une commande pendant `duree` (None = tour de pompe programmé).
async fn attendre(cmd_rx: &mut mpsc::UnboundedReceiver<Cmd>, duree: Duration) -> Option<Cmd> {
    tokio::time::timeout(duree, cmd_rx.recv()).await.unwrap_or(None)
}

/// Boucle relais : connexion, handshake, puis pompe périodique ; en cas
/// d'échec, événement Disconnected et reconnexion après une pause.
async fn relay_loop(
    engine: Arc<DringEngine>,
    url: String,
    pin: Option<[u8; 32]>,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    events: Arc<Mutex<VecDeque<RelayEvent>>>,
) {
    loop {
        let mut ws = match tokio_tungstenite::connect_async(url.as_str()).await {
            Ok((ws, _)) => ws,
            Err(e) => {
                push(
                    &events,
                    vec![RelayEvent::Disconnected {
                        detail: format!("connexion : {e}"),
                    }],
                );
                if attendre(&mut cmd_rx, PUMP_PERIOD).await.is_some() {
                    continue;
                }
                return;
            }
        };
        // Secrets du moteur : pseudonyme éphémère de la connexion.
        let (identity_secret, dh_secret) = {
            let mut id = [0u8; 32];
            let secret = engine.identity_secret();
            id.copy_from_slice(&secret[..32]);
            let mut dh = [0u8; 32];
            let dh_bytes = engine.dh_secret();
            dh.copy_from_slice(&dh_bytes[..32]);
            (id, dh)
        };
        let mut session = match poignee_de_main(&mut ws, &identity_secret, &dh_secret, pin).await {
            Ok(session) => session,
            Err(e) => {
                push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                if attendre(&mut cmd_rx, PUMP_PERIOD).await.is_some() {
                    continue;
                }
                return;
            }
        };
        push(&events, vec![RelayEvent::Connected { noise: true }]);
        let mut interval = tokio::time::interval(PUMP_PERIOD);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(e) = pomper(&engine, &mut ws, &mut session, &events).await {
                        push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                        break;
                    }
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(Cmd::Pump) => {
                        if let Err(e) = pomper(&engine, &mut ws, &mut session, &events).await {
                            push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                            break;
                        }
                    }
                    Some(Cmd::PublierBundle(bundle)) => {
                        if let Err(e) =
                            publier_bundle(&engine, &mut ws, &mut session, &bundle, &events).await
                        {
                            push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                            break;
                        }
                    }
                    Some(Cmd::ChercherBundle(identity)) => {
                        if let Err(e) =
                            chercher_bundle(&mut ws, &mut session, &identity, &events).await
                        {
                            push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                            break;
                        }
                    }
                    // Canal fermé ou arrêt demandé : le drop du socket
                    // ferme la connexion.
                    None | Some(Cmd::Shutdown) => return,
                },
            }
        }
        if attendre(&mut cmd_rx, PUMP_PERIOD).await.is_none() {
            return;
        }
    }
}

/// Dépose le bundle JSON du moteur sous notre identité dans
/// l'annuaire du relais ; le bilan remonte en événement.
async fn publier_bundle(
    engine: &DringEngine,
    ws: &mut WsStream,
    session: &mut NoiseSession,
    bundle: &[u8],
    events: &Arc<Mutex<VecDeque<RelayEvent>>>,
) -> Result<()> {
    let identity = unhex32(&engine.identity())?;
    let ack = echanger(ws, session, msg_bundle_put(&identity, bundle)).await?;
    if ack.len() == 1 && ack[0] == 1 {
        push(events, vec![RelayEvent::BundlePublished]);
    } else {
        push(events, vec![RelayEvent::BundleRefused]);
    }
    Ok(())
}

/// Demande le bundle d'une identité à l'annuaire ; le résultat
/// (JSON, éventuellement vide) remonte en événement BundleFetched.
async fn chercher_bundle(
    ws: &mut WsStream,
    session: &mut NoiseSession,
    identity: &[u8; 32],
    events: &Arc<Mutex<VecDeque<RelayEvent>>>,
) -> Result<()> {
    let reponse = echanger(ws, session, msg_bundle_get(identity)).await?;
    let bundle = parser_bundle(&reponse)?;
    push(events, vec![RelayEvent::BundleFetched {
        identity: hex(identity),
        bundle: bundle.unwrap_or_default(),
    }]);
    Ok(())
}

/// Gestion du canal relais (WebSocket + Noise XX) côté application.
#[derive(uniffi::Object)]
pub struct DringRelay {
    inner: Mutex<Option<Handle>>,
}

struct Handle {
    rt: tokio::runtime::Runtime,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    events: Arc<Mutex<VecDeque<RelayEvent>>>,
}

#[uniffi::export]
impl DringRelay {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { inner: Mutex::new(None) }
    }

    /// Démarre la connexion au relais `url` (wss://... ou ws://...) :
    /// handshake Noise XX (épinglage optionnel de la clé statique du
    /// relais, hex 64), pompe automatique des enveloppes dues et relevé
    /// de la boîte aux lettres.
    pub fn start(
        &self,
        engine: Arc<DringEngine>,
        url: String,
        pinned_key: Option<String>,
    ) -> Result<()> {
        let mut slot = self.inner.lock().expect("relais corrompu");
        if slot.is_some() {
            return Err(DringError::Invalid("relais déjà démarré".into()));
        }
        let pin = match pinned_key.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(unhex32(s)?),
            _ => None,
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| DringError::Engine(format!("runtime tokio : {e}")))?;
        let events: Arc<Mutex<VecDeque<RelayEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        rt.spawn(relay_loop(engine, url, pin, cmd_rx, events.clone()));
        *slot = Some(Handle { rt, cmd_tx, events });
        Ok(())
    }

    /// Arrête la connexion (idempotent).
    pub fn stop(&self) {
        if let Some(handle) = self.inner.lock().expect("relais corrompu").take() {
            let _ = handle.cmd_tx.send(Cmd::Shutdown);
            handle.rt.shutdown_timeout(Duration::from_millis(500));
        }
    }

    /// Demande un tour de pompe immédiat (après un envoi local).
    pub fn pump(&self) {
        if let Some(handle) = self.inner.lock().expect("relais corrompu").as_ref() {
            let _ = handle.cmd_tx.send(Cmd::Pump);
        }
    }

    /// Dépose notre bundle JSON dans l'annuaire du relais (les contacts
    /// pourront nous ajouter par identité). Le bilan remonte en
    /// événement (BundlePublished / BundleRefused).
    pub fn publier_bundle(&self, bundle: String) {
        if let Some(handle) = self.inner.lock().expect("relais corrompu").as_ref() {
            let _ = handle.cmd_tx.send(Cmd::PublierBundle(bundle.into_bytes()));
        }
    }

    /// Demande le bundle d'une identité (hex 64) à l'annuaire du
    /// relais ; le résultat remonte en événement BundleFetched (bundle
    /// vide si l'identité est inconnue).
    pub fn chercher_bundle(&self, identity: String) -> Result<()> {
        let identity = unhex32(&identity)?;
        if let Some(handle) = self.inner.lock().expect("relais corrompu").as_ref() {
            let _ = handle.cmd_tx.send(Cmd::ChercherBundle(identity));
        }
        Ok(())
    }

    /// Événements en attente (drain : chaque événement n'est renvoyé
    /// qu'une fois).
    pub fn events(&self) -> Vec<RelayEvent> {
        match self.inner.lock().expect("relais corrompu").as_ref() {
            Some(handle) => handle
                .events
                .lock()
                .expect("file d'événements corrompue")
                .drain(..)
                .collect(),
            None => Vec::new(),
        }
    }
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
        assert_eq!(put[0], FrameBundlePut);
        assert_eq!(&put[1..33], &identity[..]);
        let len = u32::from_be_bytes([put[33], put[34], put[35], put[36]]);
        assert_eq!(len as usize, put.len() - 37);
        // GET : [0x14][identité].
        let get = msg_bundle_get(&identity);
        assert_eq!(get.len(), 33);
        assert_eq!(get[0], FrameBundleGet);
        // Réponse : bundle JSON lu ; longueur 0 = identité inconnue.
        let resp = [FrameBundle, 0, 0, 0, 0];
        assert_eq!(parser_bundle(&resp).expect("réponse valide"), None);
        let body = b"{\"identity\":\"09\"}".to_vec();
        let mut frame = vec![FrameBundle];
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
