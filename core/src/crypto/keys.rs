//! Identités et échanges de clés.
//!
//! - Ed25519 : identités et signatures (clés d'identité, clés d'appareil).
//! - X25519 (Curve25519) : accord de clé Diffie-Hellman (X3DH, ratchet, Noise).

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

/// Paire de clés d'identité (Ed25519). La clé privée ne quitte jamais l'appareil.
#[derive(Clone)]
pub struct IdentityKeyPair {
    signing: SigningKey,
}

impl IdentityKeyPair {
    pub fn generate() -> Self {
        Self { signing: SigningKey::generate(&mut OsRng) }
    }

    /// Clé publique (32 octets), seule donnée visible du serveur et des pairs.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> ed25519_dalek::Signature {
        self.signing.sign(message)
    }

    /// Vérifie une signature pour une clé publique donnée.
    pub fn verify(public: &[u8; 32], message: &[u8], signature: &ed25519_dalek::Signature) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(public) else {
            return false;
        };
        vk.verify(message, signature).is_ok()
    }
}

/// Paire de clés Diffie-Hellman (X25519), utilisée par X3DH, le ratchet et Noise.
#[derive(Clone)]
pub struct DhKeyPair {
    secret: StaticSecret,
}

impl DhKeyPair {
    pub fn generate() -> Self {
        Self { secret: StaticSecret::random_from_rng(OsRng) }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// Clé privée brute (utilisée comme clé statique Noise).
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    /// Diffie-Hellman avec la clé publique distante.
    pub fn shared_secret(&self, remote: &[u8; 32]) -> [u8; 32] {
        self.secret.diffie_hellman(&PublicKey::from(*remote)).to_bytes()
    }
}
