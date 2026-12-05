//! ML-KEM-768 (FIPS 203) : encapsulation post-quantique pour le X3DH
//! hybride (PQXDH).
//!
//! La clé d'encapsulation est publiée dans le bundle et signée en même
//! temps que la Signed PreKey ; le ciphertext est porté par la
//! SessionRequest 0x03. La décapsulation suit le rejet implicite de
//! FIPS 203 : jamais d'erreur, un secret pseudo-aléatoire est renvoyé en
//! cas d'échec (un attaquant ne peut pas distinguer succès et échec) ;
//! la falsification se détecte au déchiffrement du message de ratchet.

use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand_core::OsRng;

type KemDecapsulationKey = <MlKem768 as KemCore>::DecapsulationKey;
type KemEncapsulationKey = <MlKem768 as KemCore>::EncapsulationKey;
type KemCiphertext = <MlKem768 as KemCore>::CiphertextSize;

/// Erreur de clé KEM invalide (encodage de longueur inattendue).
#[derive(Debug, thiserror::Error)]
#[error("clé ML-KEM invalide")]
pub struct InvalidKemKey;

/// Paire ML-KEM-768 associée à la Signed PreKey : la clé privée reste en
/// mémoire dans le moteur, la clé publique est publiée (et signée) dans
/// le bundle.
pub struct KemSpk {
    pub dk: KemDecapsulationKey,
    pub ek: [u8; 1184],
}

/// Génère une paire ML-KEM-768 (OsRng).
pub fn generate() -> KemSpk {
    let (dk, ek) = MlKem768::generate(&mut OsRng);
    KemSpk { dk, ek: ek.as_bytes().as_slice().try_into().expect("1184 octets") }
}

/// Encapsule contre la clé publique du pair : renvoie (ciphertext, secret).
pub fn encapsulate(ek: &[u8; 1184]) -> Result<([u8; 1088], [u8; 32]), InvalidKemKey> {
    let ek_arr = Array::<u8, <KemEncapsulationKey as EncodedSizeUser>::EncodedSize>::try_from(&ek[..])
        .map_err(|_| InvalidKemKey)?;
    let (ct, ss) = KemEncapsulationKey::from_bytes(&ek_arr)
        .encapsulate(&mut OsRng)
        .map_err(|_| InvalidKemKey)?;
    let mut ct_out = [0u8; 1088];
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = [0u8; 32];
    ss_out.copy_from_slice(ss.as_slice());
    Ok((ct_out, ss_out))
}

/// Décapsule avec la clé privée locale. Rejet implicite FIPS 203 : la
/// décapsulation est infaillible, un ciphertext falsifié donne un secret
/// différent qui fait échouer le déchiffrement AEAD du message.
pub fn decapsulate(dk: &KemDecapsulationKey, ct: &[u8; 1088]) -> [u8; 32] {
    let ct_arr = Array::<u8, KemCiphertext>::try_from(&ct[..]).expect("1088 octets");
    let ss = dk
        .decapsulate(&ct_arr)
        .expect("décapsulation ML-KEM infaillible (rejet implicite)");
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulation_agrees_with_decapsulation() {
        let pair = generate();
        let (ct, ss_alice) = encapsulate(&pair.ek).expect("clé valide");
        let ss_bob = decapsulate(&pair.dk, &ct);
        assert_eq!(ss_alice, ss_bob);
    }

    #[test]
    fn tampered_ciphertext_yields_different_secret() {
        // Rejet implicite FIPS 203 : ciphertext falsifié -> secret
        // différent, sans erreur explicite (détectée au déchiffrement).
        let pair = generate();
        let (mut ct, ss) = encapsulate(&pair.ek).expect("clé valide");
        ct[0] ^= 0xFF;
        assert_ne!(decapsulate(&pair.dk, &ct), ss);
    }

    #[test]
    fn wrong_decapsulation_key_yields_different_secret() {
        let other = generate();
        let (ct, ss) = encapsulate(&other.ek).expect("clé valide");
        let pair = generate();
        assert_ne!(decapsulate(&pair.dk, &ct), ss);
    }
}
