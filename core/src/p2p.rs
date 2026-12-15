//! Couche P2P v2 : enveloppe gossip, libp2p, mDNS (dial auto) et DHT.
//!
//! Deux niveaux, par ordre de confiance :
//!
//! 1. Le format (toujours compilé, aucune dépendance) : l'enveloppe
//!    `0x30` transporte n'importe quel flux Dring déjà chiffré
//!    (SessionRequest 0x01, Data 0x02, ...) vers un fil de discussion, via
//!    un topic gossip nommé `dring/v1/<fil>`. Le transport est aveugle :
//!    il n'a ni clé, ni logique de ratchet.
//! 2. L'intégration libp2p (feature `libp2p`, lourde, jamais par défaut ni
//!    pour WASM/mobile) : un swarm TCP+QUIC/Noise/Yamux avec gossipsub
//!    signé (dédup intégrée par MessageId source+séquence), découverte
//!    de pairs en LAN par mDNS avec dial automatique, DHT kademlia
//!    (protocole /dring/kad/1.0.0), et identité dérivée de la clé
//!    Ed25519 du moteur (même graine -> même PeerId).
//!
//! Limites v2, assumées : kademlia v0 s'amorce sur les pairs connus
//! (mDNS ou dial manuel), pas de rendezvous ni de relais circuit ; le
//! bootstrap de salle reste à venir. Voir docs/p2p-v0.md.
use thiserror::Error;

/// Tag de l'enveloppe transport P2P (0x30 : hors des plages moteur
/// 0x01-0x02, groupe/fichiers 0x10-0x11, relais 0x10-0x12, Noise 0x20).
pub const P2P_TAG: u8 = 0x30;

/// Version du format d'enveloppe.
pub const P2P_VERSION: u8 = 1;

/// Préfixe des topics gossip Dring.
pub const TOPIC_PREFIX: &str = "dring/v1/";

/// Longueur maximale d'un identifiant de fil dans l'enveloppe.
pub const MAX_THREAD_LEN: usize = 255;

/// Erreurs de décodage de l'enveloppe P2P.
#[derive(Debug, Error)]
pub enum P2pError {
    /// Trame trop courte pour porter l'en-tête.
    #[error("trame P2P trop courte")]
    TooShort,
    /// Le premier octet n'est pas 0x30.
    #[error("tag P2P invalide (attendu 0x30)")]
    BadTag,
    /// Fil plus long que la borne de l'en-tête (255 octets).
    #[error("fil trop long (> 255 octets)")]
    ThreadTooLong,
}

/// Enveloppe transport P2P : fil de destination + flux chiffré du moteur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pEnvelope {
    /// Version du format (1 à ce jour).
    pub version: u8,
    /// Fil/sujet de diffusion (topic gossip dérivé via `topic_name`).
    pub thread: String,
    /// Flux chiffré du moteur, transporté opaque (0x01/0x02/...).
    pub payload: Vec<u8>,
}

/// Nom du topic gossip d'un fil.
pub fn topic_name(thread: &str) -> String {
    format!("{TOPIC_PREFIX}{thread}")
}

/// Encode l'enveloppe : [0x30][version][len_fil u8][fil][payload].
pub fn encode(envelope: &P2pEnvelope) -> Result<Vec<u8>, P2pError> {
    if envelope.thread.len() > MAX_THREAD_LEN {
        return Err(P2pError::ThreadTooLong);
    }
    let mut out = Vec::with_capacity(3 + envelope.thread.len() + envelope.payload.len());
    out.push(P2P_TAG);
    out.push(envelope.version);
    out.push(envelope.thread.len() as u8);
    out.extend_from_slice(envelope.thread.as_bytes());
    out.extend_from_slice(&envelope.payload);
    Ok(out)
}

/// Décode une trame 0x30 (validation complète des longueurs).
pub fn decode(data: &[u8]) -> Result<P2pEnvelope, P2pError> {
    if data.len() < 3 {
        return Err(P2pError::TooShort);
    }
    if data[0] != P2P_TAG {
        return Err(P2pError::BadTag);
    }
    let version = data[1];
    let thread_len = data[2] as usize;
    if 3 + thread_len > data.len() {
        return Err(P2pError::TooShort);
    }
    let thread = String::from_utf8_lossy(&data[3..3 + thread_len]).into_owned();
    Ok(P2pEnvelope {
        version,
        thread,
        payload: data[3 + thread_len..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_prefix() {
        assert_eq!(topic_name("salle-42"), "dring/v1/salle-42");
    }

    #[test]
    fn envelope_round_trip() {
        let env = P2pEnvelope {
            version: P2P_VERSION,
            thread: "!salle:matrix.exemple.fr".to_string(),
            payload: vec![0x01, 0xAA, 0xBB],
        };
        let wire = encode(&env).expect("encodage");
        assert_eq!(wire[0], 0x30);
        let back = decode(&wire).expect("decodage");
        assert_eq!(back, env);
    }

    #[test]
    fn rejects_bad_tag_and_truncation() {
        // Tag étranger.
        assert!(matches!(decode(&[0x01, 0x01, 0x00]), Err(P2pError::BadTag)));
        // Trame tronquée (longueur de fil annoncée > données présentes).
        assert!(matches!(
            decode(&[0x30, 0x01, 40, b'a', b'b']),
            Err(P2pError::TooShort)
        ));
        assert!(matches!(decode(&[0x30]), Err(P2pError::TooShort)));
    }

    #[test]
    fn rejects_thread_too_long() {
        let env = P2pEnvelope {
            version: P2P_VERSION,
            thread: "x".repeat(MAX_THREAD_LEN + 1),
            payload: vec![0x01],
        };
        assert!(matches!(encode(&env), Err(P2pError::ThreadTooLong)));
    }
}

// Intégration libp2p : uniquement feature "libp2p", jamais WASM.
#[cfg(all(not(target_arch = "wasm32"), feature = "libp2p"))]
pub mod swarm {
    use std::io;
    use std::time::Duration;

    use libp2p::PeerId;
    use libp2p::identity::Keypair;
    use libp2p::swarm::NetworkBehaviour;
    use libp2p::Swarm;

    use super::topic_name;

    /// Comportement du swarm v2 : gossipsub + mDNS (dial auto) + kademlia.
    #[derive(NetworkBehaviour)]
    pub struct GossipBehaviour {
        /// Diffusion signée par fil (dédup MessageId source+séquence).
        pub gossipsub: libp2p::gossipsub::Behaviour,
        /// Découverte de pairs en LAN (annonces mDNS signées par PeerId).
        pub mdns: libp2p::mdns::tokio::Behaviour,
        /// DHT v0 : table de hachage distribuée (protocole
        /// /dring/kad/1.0.0, store mémoire).
        pub kademlia: libp2p::kad::Behaviour<libp2p::kad::store::MemoryStore>,
    }

    /// Événements produits par le comportement du swarm.
    pub type GossipEvent = <GossipBehaviour as NetworkBehaviour>::ToSwarm;

    /// Keypair libp2p dérivé de la graine Ed25519 du moteur : même
    /// identité à chaque lancement pour un appareil donné.
    pub fn keypair_from_seed(
        seed: [u8; 32],
    ) -> Result<Keypair, libp2p::identity::DecodingError> {
        Keypair::ed25519_from_bytes(seed)
    }

    /// Swarm TCP+QUIC/Noise/Yamux + gossipsub + mDNS + kademlia (v2) : les
    /// pairs du LAN s'annoncent et sont dialés automatiquement, la DHT
    /// s'amorce sur les pairs connus.
    pub fn build_swarm(
        keypair: Keypair,
    ) -> Result<Swarm<GossipBehaviour>, io::Error> {
        let swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .map_err(io::Error::other)?
            .with_quic()
            .with_behaviour(|key| {
                let config = libp2p::gossipsub::ConfigBuilder::default()
                    .heartbeat_interval(Duration::from_secs(1))
                    .validation_mode(libp2p::gossipsub::ValidationMode::Strict)
                    .build()
                    .map_err(io::Error::other)?;
                let gossipsub = libp2p::gossipsub::Behaviour::new(
                    libp2p::gossipsub::MessageAuthenticity::Signed(key.clone()),
                    config,
                )
                .map_err(io::Error::other)?;
                // Découverte LAN : annonces mDNS signées par PeerId, avec
                // dial automatique via on_event.
                let mdns = libp2p::mdns::tokio::Behaviour::new(
                    libp2p::mdns::Config::default(),
                    key.public().to_peer_id(),
                )?;
                // DHT v0 : protocole dédié Dring, pas d'interop IPFS.
                let kademlia = libp2p::kad::Behaviour::with_config(
                    key.public().to_peer_id(),
                    libp2p::kad::store::MemoryStore::new(key.public().to_peer_id()),
                    libp2p::kad::Config::new(libp2p::StreamProtocol::new(
                        "/dring/kad/1.0.0",
                    )),
                );
                Ok(GossipBehaviour { gossipsub, mdns, kademlia })
            })
            .map_err(io::Error::other)?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        Ok(swarm)
    }

    /// Abonnement au topic d'un fil.
    pub fn subscribe(
        swarm: &mut Swarm<GossipBehaviour>,
        thread: &str,
    ) -> Result<bool, libp2p::gossipsub::SubscriptionError> {
        let topic = libp2p::gossipsub::IdentTopic::new(topic_name(thread));
        swarm.behaviour_mut().gossipsub.subscribe(&topic)
    }

    /// Publication d'une enveloppe 0x30 sur le topic du fil.
    pub fn publish(
        swarm: &mut Swarm<GossipBehaviour>,
        thread: &str,
        envelope: &[u8],
    ) -> Result<libp2p::gossipsub::MessageId, libp2p::gossipsub::PublishError> {
        let topic = libp2p::gossipsub::IdentTopic::new(topic_name(thread));
        swarm.behaviour_mut().gossipsub.publish(topic, envelope)
    }

    /// Dial d'un pair par multiaddr (v1 : mDNS annonce les pairs du
    /// LAN, le dial reste à la charge de l'hôte à partir des événements
    /// du swarm).
    pub fn dial(
        swarm: &mut Swarm<GossipBehaviour>,
        addr: &str,
    ) -> Result<(), io::Error> {
        let addr: libp2p::Multiaddr = addr.parse().map_err(io::Error::other)?;
        swarm.dial(addr).map_err(io::Error::other)
    }

    /// Écoute sur une adresse (dial entrant ; requis pour être un
    /// serveur kademlia).
    pub fn listen(
        swarm: &mut Swarm<GossipBehaviour>,
        addr: &str,
    ) -> Result<(), io::Error> {
        let addr: libp2p::Multiaddr = addr.parse().map_err(io::Error::other)?;
        swarm.listen_on(addr).map(|_| ()).map_err(io::Error::other)
    }

    /// Réagit aux événements du swarm : dial automatique des pairs
    /// découverts par mDNS (les pairs déjà connectés sont ignorés).
    /// Renvoie les PeerId dialés lors de cet événement.
    pub fn on_event(
        swarm: &mut Swarm<GossipBehaviour>,
        event: GossipEvent,
    ) -> Vec<PeerId> {
        let mut dialled = Vec::new();
        if let GossipEvent::Mdns(libp2p::mdns::Event::Discovered(peers)) = event {
            for (peer_id, addr) in peers {
                if swarm.is_connected(&peer_id) {
                    continue;
                }
                if swarm.dial(addr).is_ok() {
                    dialled.push(peer_id);
                }
            }
        }
        dialled
    }

    /// Ajoute une adresse de pair connue à la table kademlia (amorçage
    /// manuel de la DHT ; le reste vient de mDNS et des requêtes).
    pub fn kademlia_add_address(
        swarm: &mut Swarm<GossipBehaviour>,
        peer_id: PeerId,
        addr: libp2p::Multiaddr,
    ) {
        swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
    }

    /// Lance le bootstrap kademlia (au moins un pair connu requis).
    pub fn kademlia_bootstrap(
        swarm: &mut Swarm<GossipBehaviour>,
    ) -> Result<libp2p::kad::QueryId, io::Error> {
        swarm
            .behaviour_mut()
            .kademlia
            .bootstrap()
            .map_err(io::Error::other)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // mDNS crée un socket netlink qui exige un contexte Tokio : les
        // tests swarm tournent donc dans un runtime tokio.
        #[tokio::test]
        async fn peer_id_stable_from_seed() {
            // Même graine -> même PeerId : l'identité libp2p est dérivée
            // de l'identité du moteur, pas générée au hasard.
            let expected =
                PeerId::from(keypair_from_seed([7u8; 32]).expect("keypair").public());
            let swarm =
                build_swarm(keypair_from_seed([7u8; 32]).expect("keypair")).expect("swarm");
            assert_eq!(*swarm.local_peer_id(), expected);

            // Une autre graine donne une autre identité.
            let other =
                build_swarm(keypair_from_seed([8u8; 32]).expect("keypair")).expect("swarm");
            assert_ne!(*other.local_peer_id(), expected);
        }

        #[tokio::test]
        async fn subscribe_ok() {
            let mut swarm =
                build_swarm(keypair_from_seed([9u8; 32]).expect("keypair")).expect("swarm");
            let ok = subscribe(&mut swarm, "fil-test").expect("abonnement");
            assert!(ok);
        }

        #[tokio::test]
        async fn dial_rejects_bad_addr() {
            let mut swarm =
                build_swarm(keypair_from_seed([10u8; 32]).expect("keypair")).expect("swarm");
            // Une multiaddr invalide est rejetée avant tout dial réseau.
            assert!(dial(&mut swarm, "pas-une-multiaddr").is_err());
        }

        #[tokio::test]
        async fn on_event_ignores_non_mdns() {
            let mut swarm =
                build_swarm(keypair_from_seed([11u8; 32]).expect("keypair")).expect("swarm");
            let ev = GossipEvent::Gossipsub(libp2p::gossipsub::Event::Subscribed {
                peer_id: PeerId::random(),
                topic: libp2p::gossipsub::TopicHash::from_raw("dring/v1/t"),
            });
            // Un événement non-mDNS ne déclenche aucun dial.
            assert!(on_event(&mut swarm, ev).is_empty());
        }

        #[tokio::test]
        async fn kademlia_bootstrap_without_peers_fails() {
            let mut swarm =
                build_swarm(keypair_from_seed([12u8; 32]).expect("keypair")).expect("swarm");
            // Sans pair connu, le bootstrap kademlia échoue proprement.
            assert!(kademlia_bootstrap(&mut swarm).is_err());
        }
    }
}