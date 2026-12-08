//! Couche P2P native (libp2p) du binding Android.
//!
//! Comme le binaire de test dring-p2p (core/cli, validé en terrain),
//! ce module branche un swarm libp2p (TCP + Noise + Yamux, découverte
//! mDNS en LAN, gossipsub pour les fils, bootstrap kademlia) au moteur
//! E2EE : chaque message publié passe par engine.send (X3DH + Double
//! Ratchet), chaque message reçu par engine.receive. Kotlin pilote la
//! boucle par commandes et draine les événements (pas de callbacks :
//! l'app interroge events() quand elle veut, la file interne borne la
//! mémoire).
//!
//! La clé libp2p est dérivée du secret d'identité (SHA-256 étiqueté) :
//! PeerId stable d'un lancement à l'autre, même modèle que les autres
//! clés dérivables du moteur.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use dring_core::engine::EngineError;
use dring_core::p2p;
use dring_core::p2p::swarm::{
    build_swarm, kademlia_bootstrap, keypair_from_seed, listen, on_event, publish, subscribe,
    GossipBehaviour, GossipEvent,
};
use dring_core::sync::envelope::Envelope;
use futures::StreamExt;
use libp2p::swarm::SwarmEvent;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::{hex, unhex32, DringEngine, DringError};

type Result<T> = std::result::Result<T, DringError>;

/// Événements remontés à Kotlin (drain via [DringP2p::events]).
#[derive(Debug, uniffi::Enum)]
pub enum P2pEvent {
    /// Pair découvert par mDNS et dialé automatiquement.
    PeerDiscovered { peer_id: String },
    /// Connexion établie avec un pair.
    Connected { peer_id: String },
    /// Message chiffré reçu et déchiffré par le moteur.
    MessageReceived { fil: String, sender: String, text: String },
    /// Rejet en clair (enveloppe invalide, chiffrement, publication...).
    Refused { fil: String, detail: String },
}

/// Commandes Kotlin -> boucle P2P.
enum Cmd {
    Publish { dest: [u8; 32], text: String },
    Shutdown,
}

/// File d'attente bornée des événements (au plus 256 en attente).
fn push(events: &Mutex<VecDeque<P2pEvent>>, evts: Vec<P2pEvent>) {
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

fn maintenant() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Boucle du swarm : événements libp2p d'un côté, commandes Kotlin de
/// l'autre (motif du CLI dring-p2p, adapté au pilotage par l'app).
async fn p2p_loop(
    mut swarm: libp2p::swarm::Swarm<GossipBehaviour>,
    engine: Arc<DringEngine>,
    fil: String,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    events: Arc<Mutex<VecDeque<P2pEvent>>>,
) {
    let mut vus: HashSet<([u8; 32], u64)> = HashSet::new();
    loop {
        tokio::select! {
            event = swarm.select_next_some() => match event {
                SwarmEvent::Behaviour(be) => match be {
                    GossipEvent::Gossipsub(libp2p::gossipsub::Event::Message { message, .. }) => {
                        let recus = traiter_recu(&engine, &mut vus, &fil, &message.data);
                        push(&events, recus);
                    }
                    other => {
                        let mut decouverts = Vec::new();
                        for peer in on_event(&mut swarm, other) {
                            decouverts.push(P2pEvent::PeerDiscovered { peer_id: peer.to_string() });
                            // La DHT s'amorce dès qu'un pair est connu
                            // (échec normal tant qu'on est seul).
                            let _ = kademlia_bootstrap(&mut swarm);
                        }
                        push(&events, decouverts);
                    }
                },
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    push(&events, vec![P2pEvent::Connected { peer_id: peer_id.to_string() }]);
                }
                _ => {}
            },
            cmd = cmd_rx.recv() => match cmd {
                Some(Cmd::Publish { dest, text }) => {
                    push(&events, publier(&mut swarm, &engine, &fil, dest, &text));
                }
                Some(Cmd::Shutdown) | None => break,
            },
        }
    }
}

/// Décode une publication gossip : enveloppe 0x30 -> Envelope moteur ->
/// déchiffrement -> messages nouveaux (dédup par (expéditeur, id)).
fn traiter_recu(
    engine: &DringEngine,
    vus: &mut HashSet<([u8; 32], u64)>,
    fil: &str,
    data: &[u8],
) -> Vec<P2pEvent> {
    let enveloppe = match p2p::decode(data) {
        Ok(e) => e,
        Err(_) => {
            return vec![P2pEvent::Refused {
                fil: fil.to_string(),
                detail: "enveloppe P2P invalide".into(),
            }];
        }
    };
    let env = match Envelope::from_bytes(&enveloppe.payload) {
        Ok(e) => e,
        Err(_) => {
            return vec![P2pEvent::Refused {
                fil: fil.to_string(),
                detail: "enveloppe moteur invalide".into(),
            }];
        }
    };
    let now = maintenant();
    let mut moteur = engine.inner.lock().expect("moteur corrompu");
    match moteur.receive(&env, now) {
        Ok(()) => {}
        // Déjà traité (autre transport, rejeu) : silencieux, comme le CLI.
        Err(EngineError::NotForMe) | Err(EngineError::Duplicate) => return Vec::new(),
        Err(e) => {
            return vec![P2pEvent::Refused {
                fil: fil.to_string(),
                detail: format!("réception refusée : {e}"),
            }];
        }
    }
    let mut out = Vec::new();
    for m in moteur.pending_messages(now) {
        if vus.insert((m.sender, m.id)) {
            out.push(P2pEvent::MessageReceived {
                fil: fil.to_string(),
                sender: hex(&m.sender),
                text: String::from_utf8_lossy(&m.ciphertext).into_owned(),
            });
            let _ = moteur.acknowledge(m.id);
        }
    }
    out
}

/// Chiffre via le moteur et publie sur le fil (motif CLI).
fn publier(
    swarm: &mut libp2p::swarm::Swarm<GossipBehaviour>,
    engine: &DringEngine,
    fil: &str,
    dest: [u8; 32],
    text: &str,
) -> Vec<P2pEvent> {
    let now = maintenant();
    let mut moteur = engine.inner.lock().expect("moteur corrompu");
    let env = match moteur.send(&dest, text.as_bytes(), now) {
        Ok(env) => env,
        Err(e) => {
            return vec![P2pEvent::Refused {
                fil: fil.to_string(),
                detail: format!("échec de chiffrement : {e}"),
            }];
        }
    };
    let enveloppe = p2p::P2pEnvelope {
        version: p2p::P2P_VERSION,
        thread: fil.to_string(),
        payload: env.to_bytes(),
    };
    let encoded = match p2p::encode(&enveloppe) {
        Ok(b) => b,
        Err(e) => {
            return vec![P2pEvent::Refused {
                fil: fil.to_string(),
                detail: format!("encodage P2P : {e}"),
            }];
        }
    };
    match publish(swarm, fil, &encoded) {
        Ok(_) => {
            moteur.mark_sent(env.id);
            Vec::new()
        }
        Err(e) => {
            moteur.mark_failed(env.id, maintenant());
            vec![P2pEvent::Refused {
                fil: fil.to_string(),
                detail: format!("échec de publication : {e}"),
            }]
        }
    }
}

/// P2P libp2p natif pour l'app Android : swarm TCP/Noise + mDNS +
/// gossipsub + kademlia branché au moteur E2EE partagé.
#[derive(uniffi::Object)]
pub struct DringP2p {
    inner: Mutex<Option<Handle>>,
}

struct Handle {
    rt: tokio::runtime::Runtime,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    events: Arc<Mutex<VecDeque<P2pEvent>>>,
    peer_id: String,
    fil: String,
}

#[uniffi::export]
impl DringP2p {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { inner: Mutex::new(None) }
    }

    /// Démarre le swarm : écoute TCP sur `port`, découverte mDNS en LAN,
    /// abonnement aux fils (`fils`, le premier sert à la publication).
    /// La clé libp2p est dérivée du secret du moteur (PeerId stable).
    /// Renvoie le PeerId local.
    pub fn start(&self, engine: Arc<DringEngine>, port: u32, fils: Vec<String>) -> Result<String> {
        let mut slot = self.inner.lock().expect("p2p corrompu");
        if slot.is_some() {
            return Err(DringError::Invalid("P2P déjà démarré".into()));
        }
        let fil = fils
            .first()
            .cloned()
            .ok_or_else(|| DringError::Invalid("au moins un fil attendu".into()))?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| DringError::Engine(format!("runtime tokio : {e}")))?;
        // Clé libp2p dérivée du secret d'identité : même graine = même
        // PeerId, redémarrage compris.
        let mut h = Sha256::new();
        h.update(b"dring-android:libp2p:");
        h.update(&engine.identity_secret());
        let seed: [u8; 32] = h.finalize().into();
        let events: Arc<Mutex<VecDeque<P2pEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
        // Swarm construit DANS le runtime : le comportement mDNS crée un
        // socket dès la construction (panique hors runtime Tokio).
        let (peer_id, swarm) = rt.block_on(async {
            let keypair = keypair_from_seed(seed).map_err(|e| DringError::Engine(e.to_string()))?;
            let mut swarm = build_swarm(keypair).map_err(|e| DringError::Engine(e.to_string()))?;
            listen(&mut swarm, &format!("/ip4/0.0.0.0/tcp/{port}"))
                .map_err(|e| DringError::Engine(e.to_string()))?;
            for f in &fils {
                subscribe(&mut swarm, f).map_err(|e| DringError::Engine(e.to_string()))?;
            }
            Ok::<_, DringError>((swarm.local_peer_id().to_string(), swarm))
        })?;
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        rt.spawn(p2p_loop(swarm, engine, fil.clone(), cmd_rx, events.clone()));
        *slot = Some(Handle { rt, cmd_tx, events, peer_id: peer_id.clone(), fil });
        Ok(peer_id)
    }

    /// Arrête le swarm (idempotent).
    pub fn stop(&self) {
        if let Some(handle) = self.inner.lock().expect("p2p corrompu").take() {
            let _ = handle.cmd_tx.send(Cmd::Shutdown);
            handle.rt.shutdown_timeout(std::time::Duration::from_millis(500));
        }
    }

    /// Publie un texte chiffré vers `dest` (identité hex du contact) sur
    /// le fil principal ; les événements remontent via events().
    pub fn publish(&self, dest: String, text: String) -> Result<()> {
        let dest = unhex32(&dest)?;
        // Le garde-fou vit dans une liaison : un guard temporaire en chaîne
        // serait libéré avant la fin de l'instruction (E0716).
        let guard = self.inner.lock().expect("p2p corrompu");
        let Some(handle) = guard.as_ref() else {
            return Err(DringError::Invalid("P2P non démarré".into()));
        };
        handle
            .cmd_tx
            .send(Cmd::Publish { dest, text })
            .map_err(|_| DringError::Invalid("boucle P2P arrêtée".into()))
    }

    /// Événements en attente (drain : chaque événement n'est renvoyé
    /// qu'une fois).
    pub fn events(&self) -> Vec<P2pEvent> {
        match self.inner.lock().expect("p2p corrompu").as_ref() {
            Some(handle) => handle
                .events
                .lock()
                .expect("file d'événements corrompue")
                .drain(..)
                .collect(),
            None => Vec::new(),
        }
    }

    /// PeerId libp2p local, si démarré.
    pub fn peer_id(&self) -> Option<String> {
        self.inner
            .lock()
            .expect("p2p corrompu")
            .as_ref()
            .map(|h| h.peer_id.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La file d'événements ne grandit pas sans borne (app lente à drainer).
    #[test]
    fn event_queue_is_bounded() {
        let events: Arc<Mutex<VecDeque<P2pEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
        let flood: Vec<P2pEvent> = (0..400)
            .map(|i| P2pEvent::Connected { peer_id: format!("peer{i}") })
            .collect();
        push(&events, flood);
        assert_eq!(events.lock().unwrap().len(), 256);
    }
}
