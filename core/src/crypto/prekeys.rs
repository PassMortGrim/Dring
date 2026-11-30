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
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash::hkdf_sha256(&[], ikm, b"dring-x3dh-v2", 32));
    out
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
}
