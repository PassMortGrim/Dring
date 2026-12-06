//! PreKeys et X3DH (spéc Signal, section 3) : Signed PreKey + One-Time
//! PreKeys et dérivation du secret initial de session.
//!
//! DH1 = DH(IKa, SPKb) : authentification de l'initiateur (seul le
//! détenteur d'IKa peut le calculer) ;
//! DH2 = DH(EKa, IKb), DH3 = DH(EKa, SPKb) : confidentialité même si la
//! clé statique de l'initiateur fuit après coup ;
//! DH4 = DH(EKa, OPKb) : confidentialité forward quand le répondeur est
//! hors ligne (OPK consommée une seule fois).
//! SK = HKDF(F || DH1 || DH2 || DH3 [|| DH4]), F = 32 octets nuls
//! (préfixe de domaine X25519, spéc 3.3).

use crate::crypto::{hash, keys};

/// Taille du lot de One-Time PreKeys rechargé quand le stock s'épuise.
pub const ONE_TIME_PREKEY_BATCH: usize = 10;

/// Identifiant sentinelle « pas de One-Time PreKey » (format filaire).
pub const NO_ONE_TIME_PREKEY: u64 = 0;

/// Taille de la clé d'encapsulation ML-KEM-768 (FIPS 203).
pub const KEM_PK_BYTES: usize = 1184;
/// Taille du ciphertext ML-KEM-768 (FIPS 203).
pub const KEM_CT_BYTES: usize = 1088;
/// Taille encodée de la clé de décapsulation ML-KEM-768 (FIPS 203).
pub const KEM_DK_BYTES: usize = 2400;
/// Taille de la clé publique ML-DSA-65 encodée (FIPS 204, feature "pqsig").
pub const MLDSA_PK_BYTES: usize = 1952;
/// Taille d'une signature ML-DSA-65 encodée (FIPS 204, feature "pqsig").
pub const MLDSA_SIG_BYTES: usize = 3309;

/// SK X3DH côté initiateur (Alice) : IKa = clé statique X25519 locale,
/// EKa = éphémère locale ; SPKb / OPKb = clés publiques du bundle du pair.
pub fn shared_secret(
    identity_static: &keys::DhKeyPair,
    eph: &keys::DhKeyPair,
    peer_identity: &[u8; 32],
    peer_signed_prekey: &[u8; 32],
    peer_one_time_prekey: Option<&[u8; 32]>,
) -> [u8; 32] {
    let dh1 = identity_static.shared_secret(peer_signed_prekey);
    let dh2 = eph.shared_secret(peer_identity);
    let dh3 = eph.shared_secret(peer_signed_prekey);
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(&[0u8; 32]);
    ikm.extend_from_slice(&dh1);
    ikm.extend_from_slice(&dh2);
    ikm.extend_from_slice(&dh3);
    if let Some(opk) = peer_one_time_prekey {
        ikm.extend_from_slice(&eph.shared_secret(opk));
    }
    hkdf(&ikm)
}

/// SK X3DH côté répondeur (Bob) : mêmes DH calculés en miroir, avec sa
/// propre One-Time PreKey consommée s'il y en a une.
pub fn respond(
    identity_static: &keys::DhKeyPair,
    signed_prekey: &keys::DhKeyPair,
    initiator_identity: &[u8; 32],
    initiator_ephemeral: &[u8; 32],
    own_one_time_prekey: Option<&keys::DhKeyPair>,
) -> [u8; 32] {
    let dh1 = signed_prekey.shared_secret(initiator_identity);
    let dh2 = identity_static.shared_secret(initiator_ephemeral);
    let dh3 = signed_prekey.shared_secret(initiator_ephemeral);
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(&[0u8; 32]);
    ikm.extend_from_slice(&dh1);
    ikm.extend_from_slice(&dh2);
    ikm.extend_from_slice(&dh3);
    if let Some(opk) = own_one_time_prekey {
        ikm.extend_from_slice(&opk.shared_secret(initiator_ephemeral));
    }
    hkdf(&ikm)
}

fn hkdf(ikm: &[u8]) -> [u8; 32] {
    hkdf_info(ikm, b"dring-x3dh-v2")
}

/// HKDF à étiquette explicite : séparation de domaine entre le X3DH
/// classique (dring-x3dh-v2) et le X3DH hybride PQXDH (dring-x3dh-v3-pq).
fn hkdf_info(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash::hkdf_sha256(&[], ikm, info, 32));
    out
}

/// SK X3DH hybride (PQXDH) côté initiateur : identique à shared_secret,
/// avec le secret ML-KEM-768 encapsulé contre la clé KEM du pair mélangé
/// en fin d'IKM, sous l'étiquette dédiée "dring-x3dh-v3-pq". Un attaquant
/// devrait casser ET le Diffie-Hellman ET le KEM pour retrouver SK.
#[cfg(feature = "pq")]
pub fn shared_secret_pq(
    identity_static: &keys::DhKeyPair,
    eph: &keys::DhKeyPair,
    peer_identity: &[u8; 32],
    peer_signed_prekey: &[u8; 32],
    peer_one_time_prekey: Option<&[u8; 32]>,
    kem_secret: &[u8; 32],
) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(160);
    ikm.extend_from_slice(&[0u8; 32]);
    ikm.extend_from_slice(&identity_static.shared_secret(peer_signed_prekey));
    ikm.extend_from_slice(&eph.shared_secret(peer_identity));
    ikm.extend_from_slice(&eph.shared_secret(peer_signed_prekey));
    if let Some(opk) = peer_one_time_prekey {
        ikm.extend_from_slice(&eph.shared_secret(opk));
    }
    ikm.extend_from_slice(kem_secret);
    hkdf_info(&ikm, b"dring-x3dh-v3-pq")
}

/// SK X3DH hybride (PQXDH) côté répondeur : mêmes DH calculés en miroir,
/// secret KEM décapsulé mélangé en fin d'IKM.
#[cfg(feature = "pq")]
pub fn respond_pq(
    identity_static: &keys::DhKeyPair,
    signed_prekey: &keys::DhKeyPair,
    initiator_identity: &[u8; 32],
    initiator_ephemeral: &[u8; 32],
    own_one_time_prekey: Option<&keys::DhKeyPair>,
    kem_secret: &[u8; 32],
) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(160);
    ikm.extend_from_slice(&[0u8; 32]);
    ikm.extend_from_slice(&signed_prekey.shared_secret(initiator_identity));
    ikm.extend_from_slice(&identity_static.shared_secret(initiator_ephemeral));
    ikm.extend_from_slice(&signed_prekey.shared_secret(initiator_ephemeral));
    if let Some(opk) = own_one_time_prekey {
        ikm.extend_from_slice(&opk.shared_secret(initiator_ephemeral));
    }
    ikm.extend_from_slice(kem_secret);
    hkdf_info(&ikm, b"dring-x3dh-v3-pq")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initiator_and_responder_agree() {
        let (ika, ikb) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let (spk, opk) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let eph = keys::DhKeyPair::generate();

        let alice = shared_secret(
            &ika,
            &eph,
            &ikb.public_bytes(),
            &spk.public_bytes(),
            Some(&opk.public_bytes()),
        );
        let bob = respond(&ikb, &spk, &ika.public_bytes(), &eph.public_bytes(), Some(&opk));
        assert_eq!(alice, bob);
    }

    #[test]
    fn agrees_without_one_time_prekey() {
        let (ika, ikb) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let spk = keys::DhKeyPair::generate();
        let eph = keys::DhKeyPair::generate();
        let alice = shared_secret(&ika, &eph, &ikb.public_bytes(), &spk.public_bytes(), None);
        let bob = respond(&ikb, &spk, &ika.public_bytes(), &eph.public_bytes(), None);
        assert_eq!(alice, bob);
    }

    #[test]
    fn wrong_keys_do_not_agree() {
        let (ika, ikb) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let (spk, other_spk) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let eph = keys::DhKeyPair::generate();
        let alice = shared_secret(&ika, &eph, &ikb.public_bytes(), &spk.public_bytes(), None);
        let bob = respond(&ikb, &other_spk, &ika.public_bytes(), &eph.public_bytes(), None);
        assert_ne!(alice, bob);
    }

    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_secrets_agree_and_differ_from_classical() {
        let (ika, ikb) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let (spk, opk) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let eph = keys::DhKeyPair::generate();
        let kem = [7u8; 32];

        let alice = shared_secret_pq(
            &ika,
            &eph,
            &ikb.public_bytes(),
            &spk.public_bytes(),
            Some(&opk.public_bytes()),
            &kem,
        );
        let bob = respond_pq(
            &ikb,
            &spk,
            &ika.public_bytes(),
            &eph.public_bytes(),
            Some(&opk),
            &kem,
        );
        assert_eq!(alice, bob);

        // Le secret hybride diffère du secret classique (KEM mélangé).
        let classical = shared_secret(
            &ika,
            &eph,
            &ikb.public_bytes(),
            &spk.public_bytes(),
            Some(&opk.public_bytes()),
        );
        assert_ne!(alice, classical);
    }
}
