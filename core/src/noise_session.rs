//! Session Noise XX découplée de tout transport.
//!
//! `transport/channel.rs` monte Noise au-dessus d'un flux asynchrone natif
//! (tokio). Cette variante expose la même handshake et la même session sous
//! forme de machine à états sans E/S : l'hôte (client WASM, WebRTC
//! DataChannel, futur BLE/LoRa) porte lui-même les octets d'un côté à
//! l'autre. Mêmes paramètres et même liaison d'identité Ed25519 :
//!
//!   Noise_XX_25519_ChaChaPoly_SHA256
//!   initiator : write(msg1) -> read(msg2) -> write(msg3) -> transport
//!   responder : read(msg1) -> write(msg2) -> read(msg3) -> transport
//!   puis, dans le canal chiffré : charge d'identité
//!   [pub Ed25519 32 || signature(clé Noise locale) 64]
//!   envoyée par l'initiateur, répondue par le répondeur, vérifiée chacune.

use snow::{Builder, HandshakeState, TransportState};

use crate::crypto::keys;

/// Pattern Noise, identique à transport/channel.rs.
pub const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

/// Longueur de la charge d'identité : pub Ed25519 (32) + signature (64).
pub const IDENTITY_MSG_LEN: usize = 96;

#[derive(Debug, thiserror::Error)]
pub enum NoiseError {
    #[error("handshake error")]
    Handshake,
    #[error("identity binding failed")]
    Authentication,
    #[error("crypto error")]
    Crypto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

/// Handshake Noise XX piloté par l'hôte : l'hôte alterne `next_write` et
/// `read` jusqu'à `finished`, puis bascule en session avec `into_session`.
pub struct NoiseHandshake {
    state: HandshakeState,
    role: Role,
    step: u8,
    identity: keys::IdentityKeyPair,
    dh_pub: [u8; 32],
}

impl NoiseHandshake {
    /// Handshake en tant qu'initiateur (client).
    pub fn initiator(identity: keys::IdentityKeyPair, dh_secret: [u8; 32]) -> Result<Self, NoiseError> {
        let state = build_handshake(&dh_secret).build_initiator().map_err(|_| NoiseError::Handshake)?;
        Ok(Self::new(state, Role::Initiator, identity, dh_secret))
    }

    /// Handshake en tant que répondeur (serveur/pair).
    pub fn responder(identity: keys::IdentityKeyPair, dh_secret: [u8; 32]) -> Result<Self, NoiseError> {
        let state = build_handshake(&dh_secret).build_responder().map_err(|_| NoiseError::Handshake)?;
        Ok(Self::new(state, Role::Responder, identity, dh_secret))
    }

    fn new(state: HandshakeState, role: Role, identity: keys::IdentityKeyPair, dh_secret: [u8; 32]) -> Self {
        let dh_pub = keys::DhKeyPair::from_secret(dh_secret).public_bytes();
        Self { state, role, step: 0, identity, dh_pub }
    }

    /// Prochain message de handshake à transmettre au pair.
    /// None signifie : c'est au pair d'émettre, appelez `read`.
    pub fn next_write(&mut self) -> Result<Option<Vec<u8>>, NoiseError> {
        let write_now = match (self.role, self.step) {
            (Role::Initiator, 0 | 2) => true,
            (Role::Responder, 1) => true,
            _ => false,
        };
        if !write_now {
            return Ok(None);
        }
        let message = self.write(&[])?;
        self.step += 1;
        Ok(Some(message))
    }

    /// Consomme un message de handshake reçu du pair.
    pub fn read(&mut self, message: &[u8]) -> Result<(), NoiseError> {
        let mut buf = vec![0u8; message.len() + 128];
        self.state
            .read_message(message, &mut buf)
            .map_err(|_| NoiseError::Handshake)?;
        self.step += 1;
        Ok(())
    }

    /// true quand les trois messages XX ont circulé.
    pub fn finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Bascule en session de transport (chiffrement mutuel établi).
    pub fn into_session(self) -> Result<NoiseSession, NoiseError> {
        let state = self.state.into_transport_mode().map_err(|_| NoiseError::Handshake)?;
        Ok(NoiseSession {
            state,
            identity: self.identity,
            dh_pub: self.dh_pub,
            remote_identity: [0u8; 32],
        })
    }

    fn write(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buf = vec![0u8; payload.len() + 128];
        let n = self.state.write_message(payload, &mut buf).map_err(|_| NoiseError::Handshake)?;
        Ok(buf[..n].to_vec())
    }
}

/// Session Noise XX en mode transport : chiffrement/déchiffrement de
/// messages arbitraires portés par l'hôte, avec identité du pair liée.
pub struct NoiseSession {
    state: TransportState,
    identity: keys::IdentityKeyPair,
    dh_pub: [u8; 32],
    remote_identity: [u8; 32],
}

impl NoiseSession {
    /// Chiffre un message vers le pair.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buf = vec![0u8; plaintext.len() + 64];
        let n = self.state.write_message(plaintext, &mut buf).map_err(|_| NoiseError::Crypto)?;
        Ok(buf[..n].to_vec())
    }

    /// Déchiffre un message du pair.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buf = vec![0u8; ciphertext.len() + 64];
        let n = self.state.read_message(ciphertext, &mut buf).map_err(|_| NoiseError::Crypto)?;
        Ok(buf[..n].to_vec())
    }

    /// Charge d'identité locale à chiffrer puis envoyer : lie la clé Ed25519
    /// à la clé Noise statique par signature (anti man-in-the-middle).
    pub fn identity_payload(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(IDENTITY_MSG_LEN);
        msg.extend_from_slice(&self.identity.public_bytes());
        msg.extend_from_slice(&self.identity.sign(&self.dh_pub).to_bytes());
        msg
    }

    /// Déchiffre et vérifie la charge d'identité du pair ; renvoie son
    /// identité Ed25519 si la liaison Ed25519 <-> Noise est valide.
    pub fn authenticate(&mut self, encrypted: &[u8]) -> Result<[u8; 32], NoiseError> {
        let msg = self.decrypt(encrypted)?;
        let remote_noise = self
            .state
            .get_remote_static()
            .and_then(|k| <[u8; 32]>::try_from(k).ok())
            .ok_or(NoiseError::Handshake)?;
        if msg.len() != IDENTITY_MSG_LEN {
            return Err(NoiseError::Authentication);
        }
        let mut id_pub = [0u8; 32];
        id_pub.copy_from_slice(&msg[..32]);
        let Ok(signature) = ed25519_dalek::Signature::from_slice(&msg[32..]) else {
            return Err(NoiseError::Authentication);
        };
        if !keys::IdentityKeyPair::verify(&id_pub, &remote_noise, &signature) {
            return Err(NoiseError::Authentication);
        }
        self.remote_identity = id_pub;
        Ok(id_pub)
    }

    /// Identité Ed25519 du pair (zéros avant `authenticate`).
    pub fn remote_identity(&self) -> [u8; 32] {
        self.remote_identity
    }

    /// Clé statique publique du pair : l'épinglage côté client (relais
    /// auto-hébergé) détecte toute substitution de clé.
    pub fn remote_static(&self) -> [u8; 32] {
        self.state
            .get_remote_static()
            .and_then(|k| <[u8; 32]>::try_from(k).ok())
            .unwrap_or([0u8; 32])
    }
}

// La clé est empruntée par le builder puis copiée par build_initiator/
// build_responder ; la durée de vie suit donc la référence.
fn build_handshake<'a>(dh_secret: &'a [u8; 32]) -> snow::Builder<'a> {
    let params: snow::params::NoiseParams = PATTERN.parse().expect("pattern statique valide");
    Builder::new(params).local_private_key(dh_secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (NoiseHandshake, NoiseHandshake) {
        (
            NoiseHandshake::initiator(keys::IdentityKeyPair::generate(), keys::DhKeyPair::generate().secret_bytes())
                .expect("initiator"),
            NoiseHandshake::responder(keys::IdentityKeyPair::generate(), keys::DhKeyPair::generate().secret_bytes())
                .expect("responder"),
        )
    }

    #[test]
    fn handshake_and_identity_binding() {
        let (mut alice, mut bob) = pair();

        // XX : Alice écrit, Bob lit ; Bob écrit, Alice lit ; Alice écrit, Bob lit.
        let msg1 = alice.next_write().unwrap().expect("msg1");
        assert!(bob.next_write().unwrap().is_none());
        bob.read(&msg1).unwrap();
        let msg2 = bob.next_write().unwrap().expect("msg2");
        alice.read(&msg2).unwrap();
        let msg3 = alice.next_write().unwrap().expect("msg3");
        assert!(alice.finished());
        bob.read(&msg3).unwrap();
        assert!(bob.finished());

        let mut alice = alice.into_session().unwrap();
        let mut bob = bob.into_session().unwrap();

        // Liaison d'identité dans le canal chiffré (initiateur d'abord).
        let ct = alice.encrypt(&alice.identity_payload()).unwrap();
        let alice_id = bob.authenticate(&ct).unwrap();
        let reply = bob.encrypt(&bob.identity_payload()).unwrap();
        let bob_id = alice.authenticate(&reply).unwrap();
        assert_eq!(alice_id, bob.remote_identity());
        assert_eq!(bob_id, alice.remote_identity());
    }

    #[test]
    fn transport_round_trip_and_tamper() {
        let (mut alice, mut bob) = pair();
        let msg1 = alice.next_write().unwrap().unwrap();
        bob.read(&msg1).unwrap();
        let msg2 = bob.next_write().unwrap().unwrap();
        alice.read(&msg2).unwrap();
        let msg3 = alice.next_write().unwrap().unwrap();
        bob.read(&msg3).unwrap();
        let mut alice = alice.into_session().unwrap();
        let mut bob = bob.into_session().unwrap();

        let ct = alice.encrypt(b"ping").unwrap();
        assert_eq!(bob.decrypt(&ct).unwrap(), b"ping");

        // Bit altéré : rejeté.
        let mut tampered = ct.clone();
        tampered[0] ^= 0xFF;
        assert!(bob.decrypt(&tampered).is_err());
    }

    #[test]
    fn rejects_bad_identity_binding() {
        let (mut alice, mut bob) = pair();
        let msg1 = alice.next_write().unwrap().unwrap();
        bob.read(&msg1).unwrap();
        let msg2 = bob.next_write().unwrap().unwrap();
        alice.read(&msg2).unwrap();
        let msg3 = alice.next_write().unwrap().unwrap();
        bob.read(&msg3).unwrap();
        let mut alice = alice.into_session().unwrap();
        let mut bob = bob.into_session().unwrap();

        // Eve envoie sa propre charge d'identité : la signature ne correspond
        // pas à la clé Noise statique d'Alice, l'authentification échoue.
        let eve = keys::IdentityKeyPair::generate();
        let eve_dh = keys::DhKeyPair::generate().public_bytes();
        let mut payload = Vec::new();
        payload.extend_from_slice(&eve.public_bytes());
        payload.extend_from_slice(&eve.sign(&eve_dh).to_bytes());
        let ct = alice.encrypt(&payload).unwrap();
        assert!(bob.authenticate(&ct).is_err());
    }
}
