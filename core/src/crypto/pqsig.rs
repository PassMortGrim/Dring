//! Signatures hybrides Ed25519 + ML-DSA-65 (FIPS 204).
//!
//! Chaque matériau signé par l'identité (clé statique, Signed PreKey, clé
//! éphémère d'une SessionRequest) porte DEUX signatures : la signature
//! Ed25519 historique et une signature ML-DSA-65 (catégorie NIST 3,
//! cohérente avec ML-KEM-768 de PQXDH). La clé ML-DSA est déterministe :
//! dérivée du secret d'identité (SHA-256 étiqueté, cf. la fonction
//! seed_from_identity_secret), donc stable d'un lancement à l'autre
//! sans RNG ni persistance.
//!
//! Règle « deux signatures exigées » : dès qu'un bundle annonce une clé
//! ML-DSA, les deux signatures doivent être valides (un attaquant ne
//! doit pas pouvoir retirer la signature post-quantique d'une trame).
//! Les signatures ML-DSA sont produites en variante déterministe de
//! FIPS 204 (pas d'aléa de signature, vérifiable hors ligne).

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
// Traits de signature v3 : importés via la réexportation de ml-dsa
// (ml-dsa 0.1.2 dépend de signature 3 ; dring-core n'a pas de dépendance
// directe sur la crate signature, ses traits Ed25519 viennent d'ed25519-dalek).
use ml_dsa::signature::{Keypair, Signer, Verifier};

/// Clé publique ML-DSA-65 encodée (FIPS 204).
pub const MLDSA_PK_BYTES: usize = 1952;
/// Signature ML-DSA-65 encodée (FIPS 204).
pub const MLDSA_SIG_BYTES: usize = 3309;

pub type MldsaPk = [u8; MLDSA_PK_BYTES];
pub type MldsaSig = [u8; MLDSA_SIG_BYTES];

/// Étiquette de dérivation de la graine ML-DSA depuis le secret d'identité.
pub const MLDSA_SEED_INFO: &[u8] = b"dring-mldsa-seed-v1";

/// Graine ML-DSA dérivée du secret d'identité Ed25519 (SHA-256 étiqueté).
pub fn seed_from_identity_secret(identity_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MLDSA_SEED_INFO);
    h.update(identity_secret);
    h.finalize().into()
}

/// Clé de signature ML-DSA-65 (dérivée de la graine d'identité).
pub struct MldsaKeyPair {
    sk: SigningKey<MlDsa65>,
}

impl MldsaKeyPair {
    /// Reconstruit la clé depuis une graine de 32 octets (FIPS 204).
    pub fn from_seed_bytes(seed: &[u8; 32]) -> Self {
        let seed = Seed::try_from(seed.as_slice()).expect("graine ML-DSA : 32 octets");
        Self { sk: SigningKey::<MlDsa65>::from_seed(&seed) }
    }

    /// Dérive la clé de la graine d'identité (moteur déterministe).
    pub fn from_identity_secret(identity_secret: &[u8; 32]) -> Self {
        Self::from_seed_bytes(&seed_from_identity_secret(identity_secret))
    }

    /// Clé publique ML-DSA encodée, à annoncer dans le bundle.
    pub fn public_bytes(&self) -> MldsaPk {
        let enc = self.sk.verifying_key().encode();
        let mut out = [0u8; MLDSA_PK_BYTES];
        out.copy_from_slice(enc.as_slice());
        out
    }

    /// Signature ML-DSA déterministe (variante optionnelle de FIPS 204).
    pub fn sign(&self, message: &[u8]) -> MldsaSig {
        let enc = self.sk.sign(message).encode();
        let mut out = [0u8; MLDSA_SIG_BYTES];
        out.copy_from_slice(enc.as_slice());
        out
    }
}

/// Vérifie une signature ML-DSA-65 sur une clé publique encodée.
pub fn verify(public: &MldsaPk, message: &[u8], signature: &MldsaSig) -> bool {
    let Ok(vk_enc) = EncodedVerifyingKey::<MlDsa65>::try_from(public.as_slice()) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_enc);
    let Ok(sig) = Signature::<MlDsa65>::try_from(signature.as_slice()) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_from_seed() {
        let a = MldsaKeyPair::from_seed_bytes(&[7u8; 32]);
        let b = MldsaKeyPair::from_seed_bytes(&[7u8; 32]);
        assert_eq!(a.public_bytes(), b.public_bytes());
        // Graines différentes -> clés différentes.
        let c = MldsaKeyPair::from_seed_bytes(&[8u8; 32]);
        assert_ne!(a.public_bytes(), c.public_bytes());
    }

    #[test]
    fn sign_verify_round_trip() {
        let kp = MldsaKeyPair::from_seed_bytes(&[9u8; 32]);
        let pk = kp.public_bytes();
        let sig = kp.sign(b"message de test");
        assert!(verify(&pk, b"message de test", &sig));
        assert!(!verify(&pk, b"message falsifie", &sig));
        // Signature falsifiée : rejet propre.
        let mut bad = sig;
        bad[0] ^= 0xFF;
        assert!(!verify(&pk, b"message de test", &bad));
    }

    #[test]
    fn identity_derivation_is_stable() {
        let secret = [42u8; 32];
        let a = MldsaKeyPair::from_identity_secret(&secret);
        let b = MldsaKeyPair::from_identity_secret(&secret);
        assert_eq!(a.public_bytes(), b.public_bytes());
        // Graine dérivée : indépendante du secret brut bit à bit.
        assert_ne!(seed_from_identity_secret(&secret), secret);
    }
}
