//! Transport relais QUIC (QUIC + TLS 1.3 + Noise XX) du binding Android.
//!
//! Même protocole applicatif que le relais WebSocket (relay.rs), sur un
//! flux QUIC cadré (longueur u32 big-endian) à la place des messages
//! WebSocket, contre le listener Go backend/internal/relay/quic.go :
//!   - QUIC : multiplexage de flux, migration de connexion au changement
//!     de réseau ; TLS 1.3 natif au handshake, certificat auto-signé du
//!     serveur EPINGLÉ obligatoirement (empreinte SHA-256, fail closed) :
//!     QUIC n'ouvre que le tunnel, c'est l'épinglage qui authentifie le
//!     serveur, le canal Noise authentifie le client ;
//!   - ALPN `dring` exigé des deux côtés (quic-go refuse toute connexion
//!     dont l'ALPN ne correspond pas) ;
//!   - handshake Noise XX initiateur puis liaison d'identité chiffrée
//!     (pseudonyme éphémère, cf. relay_proto.rs), PUT/FETCH/annuaire
//!     ensuite, chaque charge chiffrée par la session Noise.
//!
//! Durcissement : trames de lecture bornées (aucune allocation avant
//! validation de la longueur annoncée), délai systématique sur chaque
//! lecture/écriture et sur l'établissement, reconnexion sans blocage,
//! aucune donnée de message dans les erreurs ni les événements (seuls
//! des compteurs remontent à Kotlin).
//!
//! Feature cargo `relay-quic` (tire dring-core/quic : quinn + rustls) :
//! Android uniquement, jamais iOS (rustls tire ring, cf. relay.rs).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dring_core::crypto::keys;
use dring_core::noise_session::{NoiseHandshake, NoiseSession};
use dring_core::transport::quic;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::relay_proto::*;
use crate::{unhex32, DringEngine, DringError};

type Result<T> = std::result::Result<T, DringError>;

/// Borne de taille d'une trame reçue : le relais ne livre que des
/// enveloppes (max ~1 Mio) ; au-delà, entrée hostile, refus sans
/// allouer. Toute lecture est de toute façon sous délai.
const MAX_TRAME: usize = 4 * 1024 * 1024;
/// Délai d'établissement (connexion QUIC + handshake Noise XX).
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Écrit une trame [longueur u32 BE][charge] (cadrage du listener QUIC
/// Go, cf. backend/internal/relay/quic.go).
async fn ecrire_trame<S>(flux: &mut S, charge: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut trame = Vec::with_capacity(4 + charge.len());
    trame.extend_from_slice(&(charge.len() as u32).to_be_bytes());
    trame.extend_from_slice(charge);
    flux
        .write_all(&trame)
        .await
        .map_err(|e| DringError::Invalid(format!("relais quic : écriture impossible ({e})")))
}

/// Lit une trame [longueur u32 BE][charge] : sous délai et bornée
/// (aucune allocation avant validation de la longueur annoncée).
async fn lire_trame<S>(flux: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut entete = [0u8; 4];
    tokio::time::timeout(REPONSE_TIMEOUT, flux.read_exact(&mut entete))
        .await
        .map_err(|_| DringError::Invalid("relais quic sans réponse".into()))?
        .map_err(|e| DringError::Invalid(format!("relais quic : lecture impossible ({e})")))?;
    let longueur = u32::from_be_bytes(entete) as usize;
    if longueur > MAX_TRAME {
        return Err(DringError::Invalid(format!(
            "relais quic : trame de {longueur} octets au-delà de la borne {MAX_TRAME}"
        )));
    }
    let mut charge = vec![0u8; longueur];
    tokio::time::timeout(REPONSE_TIMEOUT, flux.read_exact(&mut charge))
        .await
        .map_err(|_| DringError::Invalid("relais quic sans réponse".into()))?
        .map_err(|e| DringError::Invalid(format!("relais quic : lecture impossible ({e})")))?;
    Ok(charge)
}

/// Handshake Noise XX initiateur sur flux QUIC cadré + liaison
/// d'identité (mêmes trames que le relais WebSocket, cf. relay_proto.rs).
async fn poignee_de_main<S>(
    flux: &mut S,
    identity_secret: &[u8; 32],
    dh_secret: &[u8; 32],
) -> Result<NoiseSession>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Pseudonyme éphémère : les secrets du moteur servent d'identité de
    // connexion, la liaison Ed25519 <-> Noise est vérifiée par le relais
    // avant toute requête. L'authenticité du SERVEUR repose sur
    // l'épinglage du certificat TLS (obligatoire, cf. start).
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
    ecrire_trame(flux, &premier).await?;
    let msg2 = lire_trame(flux).await?;
    hs.read(&msg2)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    if let Some(msg3) = hs
        .next_write()
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?
    {
        ecrire_trame(flux, &msg3).await?;
    }
    let mut session = hs
        .into_session()
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    let charge = session.identity_payload();
    let chiffre = session
        .encrypt(&charge)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    ecrire_trame(flux, &chiffre).await?;
    Ok(session)
}

/// Échange requête/réponse chiffré par la session Noise, sur trames cadrées.
async fn echanger<S>(
    flux: &mut S,
    session: &mut NoiseSession,
    msg: Vec<u8>,
) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let chiffre = session
        .encrypt(&msg)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
    ecrire_trame(flux, &chiffre).await?;
    let reponse = lire_trame(flux).await?;
    session
        .decrypt(&reponse)
        .map_err(|e| DringError::Invalid(format!("noise : {e}")))
}

/// Un tour de pompe : pousser les enveloppes dues, puis relever la
/// boîte aux lettres. Les échecs individuels de déchiffrement à la
/// réception sont silencieux (rejeu, pas pour moi), comme côté P2P.
async fn pomper<S>(
    engine: &DringEngine,
    flux: &mut S,
    session: &mut NoiseSession,
    events: &Arc<Mutex<VecDeque<RelayEvent>>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let now = maintenant();
    let dues = engine.transmissions_due(now);
    let mut sent = 0u32;
    let mut failed = 0u32;
    for envelope in dues {
        let id = envelope_id(&envelope);
        let accepte = {
            let ack = echanger(flux, session, msg_put(&envelope)).await?;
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
    let reponse = echanger(flux, session, msg_fetch(&identity)).await?;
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

/// Dépose le bundle JSON du moteur dans l'annuaire du relais.
async fn publier_bundle<S>(
    engine: &DringEngine,
    flux: &mut S,
    session: &mut NoiseSession,
    bundle: &[u8],
    events: &Arc<Mutex<VecDeque<RelayEvent>>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let identity = unhex32(&engine.identity())?;
    let ack = echanger(flux, session, msg_bundle_put(&identity, bundle)).await?;
    if ack.len() == 1 && ack[0] == 1 {
        push(events, vec![RelayEvent::BundlePublished]);
    } else {
        push(events, vec![RelayEvent::BundleRefused]);
    }
    Ok(())
}

/// Demande le bundle d'une identité à l'annuaire du relais.
async fn chercher_bundle<S>(
    flux: &mut S,
    session: &mut NoiseSession,
    identity: &[u8; 32],
    events: &Arc<Mutex<VecDeque<RelayEvent>>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let reponse = echanger(flux, session, msg_bundle_get(identity)).await?;
    let bundle = parser_bundle(&reponse)?;
    push(
        events,
        vec![RelayEvent::BundleFetched {
            identity: crate::hex(identity),
            bundle: bundle.unwrap_or_default(),
        }],
    );
    Ok(())
}

/// Connexion QUIC (épinglage du certificat, ALPN `dring`) + handshake
/// Noise XX, l'ensemble sous délai : renvoie le flux et la session.
async fn etablir(
    addr: &str,
    empreinte_cert: &[u8; 32],
    identity_secret: &[u8; 32],
    dh_secret: &[u8; 32],
) -> Result<(quic::BiStream, NoiseSession)> {
    let mut flux = tokio::time::timeout(DIAL_TIMEOUT, quic::dial_stream(addr, Some(empreinte_cert)))
        .await
        .map_err(|_| DringError::Invalid("connexion QUIC : délai dépassé".into()))?
        .map_err(|e| DringError::Invalid(format!("connexion : {e}")))?;
    let session = tokio::time::timeout(
        DIAL_TIMEOUT,
        poignee_de_main(&mut flux, identity_secret, dh_secret),
    )
    .await
    .map_err(|_| DringError::Invalid("handshake : délai dépassé".into()))??;
    Ok((flux, session))
}

/// Boucle relais QUIC : connexion, handshake, puis pompe périodique ;
/// en cas d'échec, événement Disconnected et reconnexion après une
/// pause (le drop du flux ferme la connexion QUIC).
async fn relay_quic_loop(
    engine: Arc<DringEngine>,
    addr: SocketAddr,
    empreinte_cert: [u8; 32],
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    events: Arc<Mutex<VecDeque<RelayEvent>>>,
) {
    let cible = addr.to_string();
    loop {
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
        let (mut flux, mut session) = match etablir(&cible, &empreinte_cert, &identity_secret, &dh_secret).await {
            Ok(ok) => ok,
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
                    if let Err(e) = pomper(&engine, &mut flux, &mut session, &events).await {
                        push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                        break;
                    }
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(Cmd::Pump) => {
                        if let Err(e) = pomper(&engine, &mut flux, &mut session, &events).await {
                            push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                            break;
                        }
                    }
                    Some(Cmd::PublierBundle(bundle)) => {
                        if let Err(e) =
                            publier_bundle(&engine, &mut flux, &mut session, &bundle, &events).await
                        {
                            push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                            break;
                        }
                    }
                    Some(Cmd::ChercherBundle(identity)) => {
                        if let Err(e) =
                            chercher_bundle(&mut flux, &mut session, &identity, &events).await
                        {
                            push(&events, vec![RelayEvent::Disconnected { detail: e.to_string() }]);
                            break;
                        }
                    }
                    // Canal fermé ou arrêt demandé : le drop du flux
                    // ferme la connexion QUIC.
                    None | Some(Cmd::Shutdown) => return,
                },
            }
        }
        if attendre(&mut cmd_rx, PUMP_PERIOD).await.is_none() {
            return;
        }
    }
}

/// Gestion du canal relais (QUIC + TLS épinglé + Noise XX) côté
/// application. Même modèle que DringRelay : commandes + drain
/// d'événements, pas de callbacks.
#[derive(uniffi::Object)]
pub struct DringRelayQuic {
    inner: Mutex<Option<Handle>>,
}

struct Handle {
    rt: tokio::runtime::Runtime,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    events: Arc<Mutex<VecDeque<RelayEvent>>>,
}

#[uniffi::export]
impl DringRelayQuic {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { inner: Mutex::new(None) }
    }

    /// Démarre la connexion QUIC au relais `addr` ("ip:port" ; pas de
    /// DNS : UDP direct, comme côté Go). `fingerprint` est l'empreinte
    /// SHA-256 hexadécimale (64 caractères) du certificat auto-signé du
    /// serveur, journalisée par le relais au démarrage : l'épinglage
    /// est OBLIGATOIRE (fail closed) et le démarrage est refusé sans
    /// empreinte valide.
    pub fn start(&self, engine: Arc<DringEngine>, addr: String, fingerprint: String) -> Result<()> {
        let mut slot = self.inner.lock().expect("relais corrompu");
        if slot.is_some() {
            return Err(DringError::Invalid("relais QUIC déjà démarré".into()));
        }
        let empreinte_cert = {
            let s = fingerprint.trim();
            if s.is_empty() {
                return Err(DringError::Invalid(
                    "empreinte du certificat du relais requise (épinglage obligatoire)".into(),
                ));
            }
            unhex32(s)?
        };
        let cible: SocketAddr = addr
            .trim()
            .parse()
            .map_err(|_| DringError::Invalid("adresse relais invalide (ip:port attendu)".into()))?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| DringError::Engine(format!("runtime tokio : {e}")))?;
        let events: Arc<Mutex<VecDeque<RelayEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        rt.spawn(relay_quic_loop(engine, cible, empreinte_cert, cmd_rx, events.clone()));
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

    #[tokio::test]
    async fn trames_aller_retour_et_bornes() {
        let (mut client, mut serveur) = tokio::io::duplex(64 * 1024);
        // Aller-retour de trames (y compris vide).
        ecrire_trame(&mut client, b"bonjour").await.unwrap();
        ecrire_trame(&mut client, b"").await.unwrap();
        assert_eq!(lire_trame(&mut serveur).await.unwrap(), b"bonjour");
        assert!(lire_trame(&mut serveur).await.unwrap().is_empty());
        // Longueur annoncée au-delà de la borne : refus sans allouer.
        client.write_all(&[0xff, 0xff, 0xff, 0xff]).await.unwrap();
        let err = lire_trame(&mut serveur).await.unwrap_err().to_string();
        assert!(err.contains("borne"), "rejet attendu, obtenu : {err}");
        // Trame tronquée (fin de flux pendant la charge) : échec propre.
        client.write_all(&[0, 0, 0, 9, 1, 2, 3]).await.unwrap();
        drop(client);
        assert!(lire_trame(&mut serveur).await.is_err());
    }

    #[tokio::test]
    async fn dial_stream_epinglage_reel() {
        let serveur = quic::serve(
            "127.0.0.1:0",
            keys::DhKeyPair::generate(),
            keys::IdentityKeyPair::generate(),
        )
        .await
        .unwrap();
        let addr = serveur.addr.to_string();
        let empreinte = serveur.fingerprint;
        drop(serveur.channels);
        // Bonne empreinte : le flux QUIC s'ouvre (ALPN "dring" accepté).
        let mut flux = tokio::time::timeout(DIAL_TIMEOUT, quic::dial_stream(&addr, Some(&empreinte)))
            .await
            .expect("délai dépassé")
            .expect("flux ouvert");
        ecrire_trame(&mut flux, b"ping").await.unwrap();
        // Mauvaise empreinte : refus au handshake TLS (fail closed).
        let mauvaise = [7u8; 32];
        assert!(quic::dial_stream(&addr, Some(&mauvaise)).await.is_err());
    }

    #[test]
    fn demarrage_fail_closed() {
        // Empreinte vide : refus (épinglage obligatoire).
        let err = DringRelayQuic::new()
            .start(Arc::new(DringEngine::new()), "127.0.0.1:8443".into(), "".into())
            .unwrap_err();
        assert!(err.to_string().contains("épinglage obligatoire"));
        // Empreinte non hexadécimale : refus.
        assert!(DringRelayQuic::new()
            .start(Arc::new(DringEngine::new()), "127.0.0.1:8443".into(), "zz".into())
            .is_err());
        // Adresse invalide (empreinte valide) : refus.
        let empreinte = "ab".repeat(32);
        let err = DringRelayQuic::new()
            .start(Arc::new(DringEngine::new()), "pas une adresse".into(), empreinte.clone())
            .unwrap_err();
        assert!(err.to_string().contains("adresse relais invalide"));
        // Démarrage valide (port fermé : Disconnected, boucle de
        // reconnexion) puis arrêt idempotent.
        let relay = DringRelayQuic::new();
        relay
            .start(Arc::new(DringEngine::new()), "127.0.0.1:1".into(), empreinte)
            .unwrap();
        relay.stop();
        relay.stop();
    }

    /// Deux moteurs liés (bundles vérifiés dans les deux sens).
    fn engine_pair() -> (DringEngine, DringEngine) {
        let alice = DringEngine::new();
        let bob = DringEngine::new();
        alice.add_contact_json(bob.bundle_json()).unwrap();
        bob.add_contact_json(alice.bundle_json()).unwrap();
        (alice, bob)
    }

    /// Simulateur du listener QUIC Go (backend/internal/relay/quic.go +
    /// handler.go) : Noise XX répondeur, contrôle de la taille de la
    /// liaison d'identité, stockage PUT 0x10, livraison FETCH 0x11.
    /// `boite` : enveloppes déjà en attente pour ce client ; la
    /// fonction renvoie les enveloppes PUT reçues pendant la session.
    async fn serveur_go_simule<S>(
        flux: &mut S,
        boite: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let identite = keys::IdentityKeyPair::from_secret([0x55; 32]);
        let mut hs = NoiseHandshake::responder(identite, [0x66; 32])
            .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
        let premier = lire_trame(flux).await?;
        assert_eq!(premier[0], FRAME_NOISE);
        hs.read(&premier[1..])
            .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
        let msg2 = hs
            .next_write()
            .map_err(|e| DringError::Invalid(format!("noise : {e}")))?
            .ok_or_else(|| DringError::Invalid("noise : msg2 attendu".into()))?;
        ecrire_trame(flux, &msg2).await?;
        let msg3 = lire_trame(flux).await?;
        hs.read(&msg3)
            .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
        let mut session = hs
            .into_session()
            .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
        // Liaison d'identité du client (pub Ed25519 || signature de la
        // clé Noise statique) : le listener Go la vérifie avant toute
        // requête (le simulateur contrôle la taille).
        let charge = lire_trame(flux).await?;
        let liaison = session
            .decrypt(&charge)
            .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
        assert_eq!(liaison.len(), 96);
        let mut stockees: Vec<Vec<u8>> = Vec::new();
        loop {
            let req = session
                .decrypt(&lire_trame(flux).await?)
                .map_err(|e| DringError::Invalid(format!("noise : {e}")))?;
            match req[0] {
                RELAY_PUT => {
                    let len = u32::from_be_bytes([req[1], req[2], req[3], req[4]]) as usize;
                    stockees.push(req[5..5 + len].to_vec());
                    let ack = session.encrypt(&[1]).unwrap();
                    ecrire_trame(flux, &ack).await?;
                }
                RELAY_FETCH => {
                    // La boîte du client (ce qui y attendait déjà), pas
                    // les PUT de la session (destinés à d'autres boîtes).
                    let mut resp = vec![RELAY_DELIVER];
                    resp.extend_from_slice(&(boite.len() as u32).to_be_bytes());
                    for env in &boite {
                        resp.extend_from_slice(&(env.len() as u32).to_be_bytes());
                        resp.extend_from_slice(env);
                    }
                    let livr = session.encrypt(&resp).unwrap();
                    ecrire_trame(flux, &livr).await?;
                    return Ok(stockees);
                }
                autre => {
                    return Err(DringError::Invalid(format!(
                        "requête inconnue : 0x{autre:02x}"
                    )))
                }
            }
        }
    }

    #[tokio::test]
    async fn pompe_sur_listener_quic_simule() {
        let (alice, bob) = engine_pair();
        // Horodatages réels et cohérents : les enveloppes portent une
        // date d'expiration, une émission à t=1000 relue à l'heure
        // courante serait jetée comme expirée (transmissions_due vide).
        let t = maintenant();
        // Bob a écrit à Alice : son enveloppe attend dans la boîte du relais.
        bob.send(alice.identity(), "coucou alice".into(), t).unwrap();
        let boite = bob.transmissions_due(t);
        assert_eq!(boite.len(), 1);
        // Alice a aussi un message à déposer.
        alice.send(bob.identity(), "salut bob".into(), t).unwrap();

        let (cote_client, mut cote_serveur) = tokio::io::duplex(256 * 1024);
        let serveur = tokio::spawn(async move {
            serveur_go_simule(&mut cote_serveur, boite).await
        });

        // Secrets éphémères de connexion (comme la boucle réelle).
        let mut id = [0u8; 32];
        id.copy_from_slice(&alice.identity_secret()[..32]);
        let mut dh = [0u8; 32];
        dh.copy_from_slice(&alice.dh_secret()[..32]);

        let mut flux = cote_client;
        let mut session = poignee_de_main(&mut flux, &id, &dh).await.unwrap();
        let events: Arc<Mutex<VecDeque<RelayEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
        pomper(&alice, &mut flux, &mut session, &events).await.unwrap();

        // Le serveur a stocké le PUT d'Alice et livré celui de Bob.
        let stockees = serveur.await.unwrap().unwrap();
        assert_eq!(stockees.len(), 1);

        // Événements : 1 envoyée acceptée, 1 reçue.
        let evts = events.lock().unwrap();
        assert!(evts
            .iter()
            .any(|e| matches!(e, RelayEvent::Pumped { sent: 1, failed: 0 })));
        assert!(evts.iter().any(|e| matches!(e, RelayEvent::Delivered { count: 1 })));

        // Le contenu a été déchiffré par le moteur (relais aveugle).
        let msgs = alice.pending_messages(t);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "coucou alice");
        assert_eq!(msgs[0].sender, bob.identity());
    }
}
