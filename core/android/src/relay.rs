//! Transport relais (WebSocket + Noise XX) du binding Android.
//!
//! Même protocole que le client web (clients/web/src/lib/transport/relay.ts)
//! et le serveur Go (backend/internal/relay/handler.go) ; trames,
//! événements et parsers partagés avec le transport QUIC (relay_proto.rs,
//! analysés en un seul endroit) :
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
use std::time::Duration;

use dring_core::crypto::keys;
use dring_core::noise_session::{NoiseHandshake, NoiseSession};
use futures::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::relay_proto::*;
use crate::{hex, unhex32, DringEngine, DringError};

type Result<T> = std::result::Result<T, DringError>;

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

