//! Couche P2P v0 : enveloppe gossip et int\u00e9gration libp2p.
//!
//! Deux niveaux, par ordre de confiance :
//!
//! 1. Le format (toujours compil\u00e9, aucune d\u00e9pendance) : l'enveloppe
//!    \`0x30\` transporte n'importe quel flux Dring d\u00e9j\u00e0 chiffr\u00e9
//!    (SessionRequest 0x01, Data 0x02, ...) vers un fil de discussion, via
//!    un topic gossip nomm\u00e9 \`dring/v1/<fil>\`. Le transport est aveugle :
//!    il n'a ni cl\u00e9, ni logique de ratchet.
//! 2. L'int\u00e9gration libp2p (feature \`libp2p\`, lourde, jamais par d\u00e9faut ni
//!    pour WASM/mobile) : un swarm TCP/Noise/Yamux avec gossipsub
//!    sign\u00e9 (d\u00e9dup int\u00e9gr\u00e9e par MessageId source+s\u00e9quence) et identit\u00e9
//!    d\u00e9riv\u00e9e de la cl\u00e9 Ed25519 du moteur (m\u00eame graine -> m\u00eame PeerId).
//!
//! Limites v0, assum\u00e9es : pas de d\u00e9couverte de pairs (pas de mDNS/DHT),
//! pas de bootstrap de salle, pas de relais circuit (rendezvous) ; la
//! livraison d\u00e9pend donc des pairs configur\u00e9s manuellement \u00e0 ce stade.
//! Voir docs/p2p-v0.md.
use thiserror::Error;

/// Tag de l'enveloppe transport P2P (0x30 : hors des plages moteur
/// 0x01-0x02, groupe/fichiers 0x10-0x11, relais 0x10-0x12, Noise 0x20).
pub const P2P_TAG: u8 = 0x30;

/// Version du format d'enveloppe.
pub const P2P_VERSION: u8 = 1;

/// Pr\u00e9fixe des topics gossip Dring.
pub const TOPIC_PREFIX: &str = "dring/v1/";

/// Longueur maximale d'un identifiant de fil dans l'enveloppe.
pub const MAX_THREAD_LEN: usize = 255;

/// Erreurs de d\u00e9codage de l'enveloppe P2P.
#[derive(Debug, Error)]
pub enum P2pError {
    /// Trame trop courte pour porter l'en-t\u00eate.
    #[error("trame P2P trop courte")]
    TooShort,
    /// Le premier octet n'est pas 0x30.
    #[error("tag P2P invalide (attendu 0x30)")]
    BadTag,
    /// Fil plus long que la borne de l'en-t\u00eate (255 octets).
    #[error("fil trop long (> 255 octets)")]
    ThreadTooLong,
}

/// Enveloppe transport P2P : fil de destination + flux chiffr\u00e9 du moteur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pEnvelope {
    /// Version du format (1 \u00e0 ce jour).
    pub version: u8,
    /// Fil/sujet de diffusion (topic gossip d\u00e9riv\u00e9 via \`topic_name\`).
    pub thread: String,
    /// Flux chiffr\u00e9 du moteur, transport\u00e9 opaque (0x01/0x02/...).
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

/// D\u00e9code une trame 0x30 (validation compl\u00e8te des longueurs).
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
        let back = decode(&wire).expect("d\u00e9codage");
        assert_eq!(back, env);
    }

    #[test]
    fn rejects_bad_tag_and_truncation() {
        // Tag \u00e9tranger.
        assert!(matches!(decode(&[0x01, 0x01, 0x00]), Err(P2pError::BadTag)));
        // Trame tronqu\u00e9e (longueur de fil annonc\u00e9e > donn\u00e9es pr\u00e9sentes).
        assert!(matches!(decode(&[0x30, 0x01, 40, b'a', b'b']), Err(P2pError::TooShort)));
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

// Int\u00e9gration libp2p : uniquement feature "libp2p", jamais WASM.
#[cfg(all(not(target_arch = "wasm32"), feature = "libp2p"))]
pub mod swarm {
    use std::time::Duration;

    use libp2p::identity::Keypair;
    use libp2p::swarm::NetworkBehaviour;
    use libp2p::{PeerId, Swarm};

    use super::topic_name;

    /// Comportement du swarm v0 : gossipsub seul.
    #[derive(NetworkBehaviour)]
    pub struct GossipBehaviour {
        /// Diffusion sign\u00e9e par fil (d\u00e9dup MessageId source+s\u00e9quence).
        pub gossipsub: libp2p::gossipsub::Behaviour,
    }

    /// Keypair libp2p d\u00e9riv\u00e9 de la graine Ed25519 du moteur : m\u00eame
    /// identit\u00e9 \u00e0 chaque lancement pour un appareil donn\u00e9.
    pub fn keypair_from_seed(
        seed: [u8; 32],
    ) -> Result<Keypair, libp2p::identity::DecodingError> {
        Keypair::ed25519_from_bytes(seed)
    }

    /// Swarm TCP/Noise/Yamux + gossipsub v0. Pas de d\u00e9couverte : les
    /// pairs sont dial\u00e9s manuellement par l'h\u00f4te (v0 assum\u00e9e).
    pub fn build_swarm(keypair: Keypair) -> Swarm<GossipBehaviour> {
        libp2p::SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .expect("transport TCP/Noise/Yamux valide")
            .with_behaviour(|key| {
                let config = libp2p::gossipsub::ConfigBuilder::default()
                    .heartbeat_interval(Duration::from_secs(1))
                    .validation_mode(libp2p::gossipsub::ValidationMode::Strict)
                    .build()
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                let gossipsub = libp2p::gossipsub::Behaviour::new(
                    libp2p::gossipsub::MessageAuthenticity::Signed(key.clone()),
                    config,
                )
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                Ok(GossipBehaviour { gossipsub })
            })?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build()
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

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn peer_id_stable_from_seed() {
            // M\u00eame graine -> m\u00eame PeerId : l'identit\u00e9 libp2p est d\u00e9riv\u00e9e
            // de l'identit\u00e9 du moteur, pas g\u00e9n\u00e9r\u00e9e au hasard.
            let expected = PeerId::from(keypair_from_seed([7u8; 32]).expect("keypair").public());
            let swarm = build_swarm(keypair_from_seed([7u8; 32]).expect("keypair"));
            assert_eq!(*swarm.local_peer_id(), expected);

            // Une autre graine donne une autre identit\u00e9.
            let other = build_swarm(keypair_from_seed([8u8; 32]).expect("keypair"));
            assert_ne!(*other.local_peer_id(), expected);
        }

        #[test]
        fn subscribe_ok() {
            let mut swarm = build_swarm(keypair_from_seed([9u8; 32]).expect("keypair"));
            let ok = subscribe(&mut swarm, "fil-test").expect("abonnement");
            assert!(ok);
        }
    }
}
