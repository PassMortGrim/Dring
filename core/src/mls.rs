//! Fondations MLS (RFC 9420) v0 pour Dring.
//!
//! Périmètre v0 : les briques de base qu'un client MLS complet réutilisera,
//! testées séparément du moteur :
//!
//! - mathématique d'arbre (§5.2) : feuilles, chemins directs, copaths,
//!   sur un arbre binaire complet (nombre de feuilles puissance de 2) ;
//! - HPKE en mode base (RFC 9180) avec la suite MLS obligatoire
//!   X25519 + HKDF-SHA256 + AES-256-GCM (seal/open, encapsulation) ;
//! - chaîne de secrets d'époque (§8.4) : secrets dérivés par époque à
//!   partir du secret d'initialisation et du contexte de groupe, avec
//!   passage à l'époque suivante.
//!
//! Ce module n'est PAS un client MLS : pas de ratchet tree signé,
//! pas de commits/welcomes, pas d'avis de suppression. Le E2EE pair-à-pair
//! du moteur (X3DH + Double Ratchet) reste la voie principale ; ces
//! fondations préparent le chiffrement de groupe MLS.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::{Hkdf, HkdfExtract};
use rand_core::RngCore;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

/// Erreurs des fondations MLS.
#[derive(Debug, Error)]
pub enum MlsError {
    /// La décapsulation ou le déchiffrement HPKE a échoué (mauvaise clé,
    /// texte chiffré modifié, AAD différent).
    #[error("HPKE : échec de déchiffrement")]
    HpkeOpen,
    /// Le nombre de feuilles doit être une puissance de 2 (>= 1).
    #[error("arbre : nombre de feuilles invalide (puissance de 2 attendue)")]
    InvalidLeafCount,
    /// La feuille demandée est hors bornes.
    #[error("arbre : feuille hors bornes")]
    InvalidLeaf,
    /// Longueur de clé inattendue dans une dérivation.
    #[error("dérivation : longueur de clé invalide")]
    InvalidKeyLength,
    /// Signature Ed25519 invalide (KeyPackage, commit ou message).
    #[error("MLS : signature invalide")]
    BadSignature,
    /// Encodage binaire malformé.
    #[error("MLS : encodage malformé")]
    BadBlob,
    /// Commit ou message d'une autre époque.
    #[error("MLS : mauvaise époque")]
    WrongEpoch,
    /// Plus de feuille libre dans l'arbre du groupe.
    #[error("MLS : groupe plein")]
    GroupFull,
    /// Feuille vide ou absente (membre inconnu ou retiré).
    #[error("MLS : membre inconnu")]
    UnknownMember,
    /// Cette identité est déjà membre du groupe.
    #[error("MLS : membre déjà présent")]
    DuplicateMember,
    /// Ciphersuite non compilée dans cette construction (feature cargo
    /// absente) : le blob ou le groupe ne peut pas être interprété.
    #[error("MLS : ciphersuite non supportée par cette construction")]
    UnsupportedSuite,
}

// ---------------------------------------------------------------------------
// Arbre (mathématique §5.2)
//
// Disposition canonique en tas : la racine est le nœud 0, les enfants du
// nœud x sont 2x+1 et 2x+2, la feuille i est le nœud leaf_count-1+i.
// Les invariants (racine, longueurs de chemins, copaths) sont testés pour
// toutes les tailles usuelles ; l'alignement exact sur la disposition
// « array » du RFC 9420 §5.2 est prévu à l'étape client MLS complet.
// ---------------------------------------------------------------------------

fn check_leaf_count(leaf_count: usize) -> Result<(), MlsError> {
    if leaf_count == 0 || !leaf_count.is_power_of_two() {
        return Err(MlsError::InvalidLeafCount);
    }
    Ok(())
}

/// Index du nœud porté par la feuille `leaf`.
pub fn leaf_index(leaf: usize, leaf_count: usize) -> Result<usize, MlsError> {
    check_leaf_count(leaf_count)?;
    if leaf >= leaf_count {
        return Err(MlsError::InvalidLeaf);
    }
    Ok(leaf_count - 1 + leaf)
}

/// Frère d'un nœud (aucun pour la racine).
fn sibling(x: usize) -> Option<usize> {
    if x == 0 {
        return None;
    }
    let p = (x - 1) / 2;
    let (left, right) = (2 * p + 1, 2 * p + 2);
    Some(if x == left { right } else { left })
}

/// Chemin direct de la feuille : de son parent jusqu'à la racine incluse.
pub fn direct_path(leaf: usize, leaf_count: usize) -> Result<Vec<usize>, MlsError> {
    let mut x = leaf_index(leaf, leaf_count)?;
    let mut path = Vec::new();
    while x != 0 {
        x = (x - 1) / 2;
        path.push(x);
    }
    Ok(path)
}

/// Copath de la feuille : le frère de chaque nœud du chemin
/// (frère de la feuille, puis frères des parents jusqu'à la racine exclue).
/// Sa longueur est donc égale à celle du chemin direct.
pub fn copath(leaf: usize, leaf_count: usize) -> Result<Vec<usize>, MlsError> {
    let mut x = leaf_index(leaf, leaf_count)?;
    let mut path = Vec::new();
    if let Some(s) = sibling(x) {
        path.push(s);
    }
    while x != 0 {
        let p = (x - 1) / 2;
        if p != 0 {
            if let Some(s) = sibling(p) {
                path.push(s);
            }
        }
        x = p;
    }
    Ok(path)
}

// ---------------------------------------------------------------------------
// HPKE mode base (RFC 9180) : X25519 + HKDF-SHA256 + AES-256-GCM
// ---------------------------------------------------------------------------

/// Identifiants de la suite HPKE obligatoire de MLS (RFC 9420 §7.1).
pub const KEM_X25519: u16 = 0x0020;
/// HKDF-SHA256.
pub const KDF_HKDF_SHA256: u16 = 0x0001;
/// AES-256-GCM.
pub const AEAD_AES_256_GCM: u16 = 0x0002;

/// suite_id = "HPKE" || kem_id || kdf_id || aead_id (RFC 9180 §4).
const HPKE_SUITE_ID: [u8; 10] = *b"HPKE\x00 \x00\x01\x00\x02";

/// Paire de clés HPKE (X25519).
pub struct HpkeKeyPair {
    /// Clé privée (32 octets).
    pub sk: [u8; 32],
    /// Clé publique (32 octets), `enc` côté expéditeur.
    pub pk: [u8; 32],
}

impl HpkeKeyPair {
    /// Génère une paire aléatoire.
    pub fn generate(rng: &mut impl RngCore) -> Self {
        let mut sk = [0u8; 32];
        rng.fill_bytes(&mut sk);
        let secret = StaticSecret::from(sk);
        let pk = *PublicKey::from(&secret).as_bytes();
        Self { sk, pk }
    }
}

/// Texte chiffré HPKE : encapsulation (clé publique éphémère) + ciphertext.
pub struct HpkeCiphertext {
    /// Clé publique éphémère de l'expéditeur (encapsulation).
    pub enc: [u8; 32],
    /// Texte chiffré (AES-256-GCM, nonce de base, seq = 0).
    pub ct: Vec<u8>,
}

fn labeled_extract(salt: &[u8], label: &str, ikm: &[u8]) -> [u8; 32] {
    let mut labeled = Vec::with_capacity(7 + HPKE_SUITE_ID.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&HPKE_SUITE_ID);
    labeled.extend_from_slice(label.as_bytes());
    labeled.extend_from_slice(ikm);
    let mut ex = HkdfExtract::<Sha256>::new(Some(salt));
    ex.input_ikm(&labeled);
    let (prk, _) = ex.finalize();
    prk.into()
}

fn labeled_expand(prk: &[u8; 32], label: &str, info: &[u8], len: usize) -> Result<Vec<u8>, MlsError> {
    let mut labeled = Vec::with_capacity(2 + 7 + HPKE_SUITE_ID.len() + label.len() + info.len());
    labeled.extend_from_slice(&(len as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&HPKE_SUITE_ID);
    labeled.extend_from_slice(label.as_bytes());
    labeled.extend_from_slice(info);
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| MlsError::InvalidKeyLength)?;
    let mut okm = vec![0u8; len];
    hk.expand(&labeled, &mut okm).map_err(|_| MlsError::InvalidKeyLength)?;
    Ok(okm)
}

fn to32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(v);
    out
}

/// Secret partagé KEM : ExtractAndExpand(dh, "shared_secret", enc || pkR).
fn kem_shared_secret(dh: &[u8], enc: &[u8; 32], pk_r: &[u8; 32]) -> Result<[u8; 32], MlsError> {
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(pk_r);
    let eae_prk = labeled_extract(b"", "eae_prk", dh);
    Ok(to32(&labeled_expand(&eae_prk, "shared_secret", &kem_context, 32)?))
}

/// Ordonnanceur de clés HPKE en mode base (RFC 9180 §5.1), seq = 0.
fn key_schedule(shared_secret: &[u8; 32], info: &[u8]) -> Result<HpkeCtx, MlsError> {
    let psk_id_hash = labeled_extract(b"", "psk_id_hash", b"");
    let info_hash = labeled_extract(b"", "info_hash", info);
    let mut ks_context = Vec::with_capacity(65);
    ks_context.push(0x00); // mode base
    ks_context.extend_from_slice(&psk_id_hash);
    ks_context.extend_from_slice(&info_hash);

    let secret = labeled_extract(shared_secret, "secret", b"");
    let key = to32(&labeled_expand(&secret, "key", &ks_context, 32)?);
    let base_nonce: [u8; 12] = labeled_expand(&secret, "base_nonce", &ks_context, 12)?
        .try_into()
        .map_err(|_| MlsError::InvalidKeyLength)?;
    Ok(HpkeCtx { key, base_nonce })
}

struct HpkeCtx {
    key: [u8; 32],
    base_nonce: [u8; 12],
}

impl HpkeCtx {
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, MlsError> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| MlsError::InvalidKeyLength)?;
        let nonce = Nonce::from_slice(&self.base_nonce);
        cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .map_err(|_| MlsError::HpkeOpen)
    }

    fn open(&self, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, MlsError> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| MlsError::InvalidKeyLength)?;
        let nonce = Nonce::from_slice(&self.base_nonce);
        cipher
            .decrypt(nonce, Payload { msg: ct, aad })
            .map_err(|_| MlsError::HpkeOpen)
    }
}

/// Chiffre pour `pk_r` (HPKE mode base, un message : seq = 0).
pub fn hpke_seal(
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl RngCore,
) -> Result<HpkeCiphertext, MlsError> {
    let mut sk_e_bytes = [0u8; 32];
    rng.fill_bytes(&mut sk_e_bytes);
    let sk_e = StaticSecret::from(sk_e_bytes);
    let enc = *PublicKey::from(&sk_e).as_bytes();
    let pk_r_pub = PublicKey::from(*pk_r);
    let dh = sk_e.diffie_hellman(&pk_r_pub);
    if !dh.was_contributory() {
        return Err(MlsError::HpkeOpen);
    }
    let shared = kem_shared_secret(dh.as_bytes(), &enc, pk_r)?;
    let ctx = key_schedule(&shared, info)?;
    Ok(HpkeCiphertext { enc, ct: ctx.seal(aad, plaintext)? })
}

/// Déchiffre avec `sk_r` un message produit par [hpke_seal].
pub fn hpke_open(
    sk_r: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, MlsError> {
    let sk = StaticSecret::from(*sk_r);
    let pk_r = *PublicKey::from(&sk).as_bytes();
    let pk_e = PublicKey::from(*enc);
    let dh = sk.diffie_hellman(&pk_e);
    if !dh.was_contributory() {
        return Err(MlsError::HpkeOpen);
    }
    let shared = kem_shared_secret(dh.as_bytes(), enc, &pk_r)?;
    let ctx = key_schedule(&shared, info)?;
    ctx.open(aad, ct)
}

// ---------------------------------------------------------------------------
// Chaîne de secrets d'époque (§8.4)
// ---------------------------------------------------------------------------

/// ExpandWithLabel (RFC 9420 §8.3) : HKDF-Expand avec étiquette "MLS 1.0".
fn expand_with_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Result<Vec<u8>, MlsError> {
    let mut info = Vec::with_capacity(2 + 8 + label.len() + 4 + context.len());
    info.extend_from_slice(&(label.len() as u16).to_be_bytes());
    info.extend_from_slice(b"MLS 1.0 ");
    info.extend_from_slice(label.as_bytes());
    info.extend_from_slice(&(context.len() as u32).to_be_bytes());
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| MlsError::InvalidKeyLength)?;
    let mut okm = vec![0u8; len];
    hk.expand(&info, &mut okm).map_err(|_| MlsError::InvalidKeyLength)?;
    Ok(okm)
}

/// DeriveSecret : ExpandWithLabel à contexte vide.
fn derive_secret(secret: &[u8], label: &str) -> Result<[u8; 32], MlsError> {
    Ok(to32(&expand_with_label(secret, label, b"", 32)?))
}

/// Secrets d'une époque MLS (RFC 9420 §8.4), dérivés du secret
/// d'initialisation et du contexte de groupe encodé.
pub struct EpochSecrets {
    /// Chiffrement des messages de l'époque.
    pub encryption_secret: [u8; 32],
    /// Exporteurs de clés (applications).
    pub exporter_secret: [u8; 32],
    /// Authentification des membres.
    pub authentication_secret: [u8; 32],
    /// Clé de confirmation (reçus d'époque).
    pub confirmation_key: [u8; 32],
    /// Clé d'adhésion (MAC de feuille).
    pub membership_key: [u8; 32],
    /// Secret d'initialisation de l'époque suivante (chaîne d'époques).
    pub next_initialization_secret: [u8; 32],
}

/// Dérive les secrets de l'époque. Les secrets non utiles en v0
/// (sender_data, external, resumption) sont calculés et volontairement
/// écartés pour ne pas stocker de matière clé inutilisée.
pub fn epoch_secrets(
    initialization_secret: &[u8; 32],
    group_context: &[u8],
) -> Result<EpochSecrets, MlsError> {
    let epoch_secret = expand_with_label(initialization_secret, "epoch", group_context, 32)?;
    // On force le calcul des secrets écartés puis on les jette : même
    // structure de dérivation que le RFC (auditabilité).
    let _sender_data = derive_secret(&epoch_secret, "sender data")?;
    let _external = derive_secret(&epoch_secret, "external")?;
    let _resumption = derive_secret(&epoch_secret, "resumption")?;
    Ok(EpochSecrets {
        encryption_secret: derive_secret(&epoch_secret, "encryption")?,
        exporter_secret: derive_secret(&epoch_secret, "exporter")?,
        authentication_secret: derive_secret(&epoch_secret, "authentication")?,
        confirmation_key: derive_secret(&epoch_secret, "confirm")?,
        membership_key: derive_secret(&epoch_secret, "membership")?,
        next_initialization_secret: derive_secret(&epoch_secret, "init")?,
    })
}

#[cfg(feature = "pqmls")]
pub mod pqsuite {
    //! Ciphersuite MLS post-quantique : ML-KEM-768 dans l'arbre ratchet
    //! (docs/mls-pq.md). Chaque nœud garde un secret de 32 octets et en
    //! dérive sa paire ML-KEM de façon DÉTERMINISTE (graines d et z par
    //! HKDF étiqueté) : l'invariant v1 « clés HPKE dérivables de la chaîne
    //! de secrets » est préservé, seule la fonction secret -> publique
    //! change (X25519 scalaire -> keygen ML-KEM). L'encapsulation vers un
    //! nœud produit (kem_ct 1088 o, ct) où ct = AES-256-GCM du secret sous
    //! une clé de wrap dérivée du secret KEM (même schedule que la HPKE
    //! classique, info de suite différente).
    use hkdf::Hkdf;
    use ml_kem::array::Array;
    use ml_kem::kem::{Decapsulate, Encapsulate};
    use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
    use rand_core::{CryptoRng, RngCore};
    use sha2::Sha256;

    use super::MlsError;

    /// Clé d'encapsulation ML-KEM-768 encodée (FIPS 203).
    pub const KEM_PK_BYTES: usize = 1184;
    /// Ciphertext ML-KEM-768 encodé.
    pub const KEM_CT_BYTES: usize = 1088;

    const NODE_D_INFO: &[u8] = b"dring-mls-pq-node-d";
    const NODE_Z_INFO: &[u8] = b"dring-mls-pq-node-z";

    type Ek = <MlKem768 as KemCore>::EncapsulationKey;
    type Dk = <MlKem768 as KemCore>::DecapsulationKey;
    type Ct = <MlKem768 as KemCore>::CiphertextSize;

    fn seed_of(secret: &[u8; 32], info: &[u8]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::from_prk(secret).expect("prk de 32 octets valide");
        let mut out = [0u8; 32];
        hk.expand(info, &mut out).expect("longueur valide");
        out
    }

    fn keypair_of(secret: &[u8; 32]) -> (Dk, Ek) {
        let d: ml_kem::B32 = seed_of(secret, NODE_D_INFO).into();
        let z: ml_kem::B32 = seed_of(secret, NODE_Z_INFO).into();
        MlKem768::generate_deterministic(&d, &z)
    }

    /// Clé d'encapsulation ML-KEM dérivée du secret de nœud (déterministe).
    pub fn kem_pk_of(secret: &[u8; 32]) -> [u8; KEM_PK_BYTES] {
        let (_dk, ek) = keypair_of(secret);
        ek.as_bytes().as_slice().try_into().expect("1184 octets")
    }

    /// Chiffre `plaintext` pour le détenteur de `pk` (clé ML-KEM encodée) :
    /// renvoie (kem_ct, ct). Même schedule de clé que la HPKE classique
    /// (key_schedule, seq = 0), info de la suite appelante.
    pub fn seal(
        pk: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Vec<u8>, Vec<u8>), MlsError> {
        let ek_arr =
            Array::<u8, <Ek as EncodedSizeUser>::EncodedSize>::try_from(pk).map_err(|_| MlsError::BadBlob)?;
        let ek = Ek::from_bytes(&ek_arr);
        let (ct, ss) = ek.encapsulate(rng).map_err(|_| MlsError::HpkeOpen)?;
        let kem_ct = ct.as_slice().to_vec();
        let mut shared = [0u8; 32];
        shared.copy_from_slice(ss.as_slice());
        let ctx = super::key_schedule(&shared, info)?;
        Ok((kem_ct, ctx.seal(aad, plaintext)?))
    }

    /// Déchiffre avec le secret de nœud `secret` (dont la paire ML-KEM est
    /// dérivée) un message produit par [seal]. Un kem_ct falsifié donne un
    /// secret différent (rejet implicite FIPS 203) : l'échec est détecté
    /// au déchiffrement AEAD.
    pub fn open(
        secret: &[u8; 32],
        kem_ct: &[u8],
        info: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        if kem_ct.len() != KEM_CT_BYTES {
            return Err(MlsError::BadBlob);
        }
        let (dk, _ek) = keypair_of(secret);
        let ct_arr = Array::<u8, Ct>::try_from(kem_ct).map_err(|_| MlsError::BadBlob)?;
        let ss = dk.decapsulate(&ct_arr).expect("décapsulation ML-KEM infaillible");
        let mut shared = [0u8; 32];
        shared.copy_from_slice(ss.as_slice());
        let ctx = super::key_schedule(&shared, info)?;
        ctx.open(aad, ct)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use rand_core::OsRng;

        #[test]
        fn deterministic_kem_from_node_secret() {
            let s = [5u8; 32];
            assert_eq!(kem_pk_of(&s), kem_pk_of(&s), "dérivation déterministe");
            assert_ne!(kem_pk_of(&s), kem_pk_of(&[6u8; 32]));
            assert_eq!(kem_pk_of(&s).len(), KEM_PK_BYTES);
        }

        #[test]
        fn seal_open_roundtrip() {
            let mut rng = OsRng;
            let secret = [9u8; 32];
            let pk = kem_pk_of(&secret);
            let (kem_ct, ct) = seal(&pk, b"info", b"aad", b"secret de noeud", &mut rng).unwrap();
            assert_eq!(kem_ct.len(), KEM_CT_BYTES);
            let opened = open(&secret, &kem_ct, b"info", b"aad", &ct).unwrap();
            assert_eq!(opened, b"secret de noeud");
        }

        #[test]
        fn tampered_kem_ct_rejected() {
            let mut rng = OsRng;
            let secret = [4u8; 32];
            let pk = kem_pk_of(&secret);
            let (mut kem_ct, ct) = seal(&pk, b"info", b"aad", b"confidentiel", &mut rng).unwrap();
            kem_ct[0] ^= 0xFF;
            assert!(open(&secret, &kem_ct, b"info", b"aad", &ct).is_err());
            // AAD différent : rejeté aussi.
            let (kem_ct, ct) = seal(&pk, b"info", b"aad", b"confidentiel", &mut rng).unwrap();
            assert!(open(&secret, &kem_ct, b"info", b"autre aad", &ct).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn tree_invariants() {
        for &leaves in &[1usize, 2, 4, 8, 32, 128] {
            for leaf in 0..leaves {
                let x = leaf_index(leaf, leaves).unwrap();
                assert!(x < 2 * leaves - 1);
                let path = direct_path(leaf, leaves).unwrap();
                let co = copath(leaf, leaves).unwrap();
                if leaves == 1 {
                    assert!(path.is_empty() && co.is_empty());
                } else {
                    assert_eq!(*path.last().unwrap(), 0, "racine");
                    assert_eq!(path.len(), co.len(), "copath de même longueur");
                }
                // Tous les indices valides, pas de doublon.
                for &n in path.iter().chain(co.iter()) {
                    assert!(n < 2 * leaves - 1);
                }
                let mut all = path.clone();
                all.extend_from_slice(&co);
                all.sort_unstable();
                all.dedup();
                assert_eq!(all.len(), path.len() + co.len(), "pas de doublon");
            }
        }
    }

    #[test]
    fn tree_invalid_inputs() {
        assert!(matches!(leaf_index(0, 3), Err(MlsError::InvalidLeafCount)));
        assert!(matches!(leaf_index(0, 0), Err(MlsError::InvalidLeafCount)));
        assert!(matches!(leaf_index(2, 2), Err(MlsError::InvalidLeaf)));
    }

    #[test]
    fn hpke_roundtrip() {
        let mut rng = OsRng;
        let kp = HpkeKeyPair::generate(&mut rng);
        let info = b"groupe dring v0";
        let aad = b"epoch 1, feuille 3";
        let msg = b"message de test MLS, accents et chiffrement";
        let sealed = hpke_seal(&kp.pk, info, aad, msg, &mut rng).unwrap();
        let opened = hpke_open(&kp.sk, &sealed.enc, info, aad, &sealed.ct).unwrap();
        assert_eq!(opened, msg);
    }

    #[test]
    fn hpke_wrong_key_rejected() {
        let mut rng = OsRng;
        let kp = HpkeKeyPair::generate(&mut rng);
        let autre = HpkeKeyPair::generate(&mut rng);
        let sealed = hpke_seal(&kp.pk, b"info", b"aad", b"secret", &mut rng).unwrap();
        assert!(matches!(
            hpke_open(&autre.sk, &sealed.enc, b"info", b"aad", &sealed.ct),
            Err(MlsError::HpkeOpen)
        ));
        // AAD différent : rejeté aussi.
        assert!(matches!(
            hpke_open(&kp.sk, &sealed.enc, b"info", b"autre aad", &sealed.ct),
            Err(MlsError::HpkeOpen)
        ));
    }

    #[test]
    fn hpke_two_messages_differ() {
        let mut rng = OsRng;
        let kp = HpkeKeyPair::generate(&mut rng);
        let a = hpke_seal(&kp.pk, b"info", b"aad", b"meme message", &mut rng).unwrap();
        let b = hpke_seal(&kp.pk, b"info", b"aad", b"meme message", &mut rng).unwrap();
        assert_ne!(a.enc, b.enc, "encapsulations éphémères différentes");
        assert_ne!(a.ct, b.ct);
    }

    #[test]
    fn epoch_secrets_deterministic_and_distinct() {
        let init = [7u8; 32];
        let ctx1 = b"groupe:dring-test;epoch:1";
        let ctx2 = b"groupe:dring-test;epoch:2";
        let s1a = epoch_secrets(&init, ctx1).unwrap();
        let s1b = epoch_secrets(&init, ctx1).unwrap();
        let s2 = epoch_secrets(&init, ctx2).unwrap();
        assert_eq!(s1a.encryption_secret, s1b.encryption_secret);
        assert_ne!(s1a.encryption_secret, s2.encryption_secret);
        // Tous les secrets dérivés sont deux à deux distincts.
        let all = [
            s1a.encryption_secret,
            s1a.exporter_secret,
            s1a.authentication_secret,
            s1a.confirmation_key,
            s1a.membership_key,
            s1a.next_initialization_secret,
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
    }

    #[test]
    fn epoch_chain_advances() {
        let mut init = [1u8; 32];
        let mut epoch = 1u32;
        for _ in 0..4 {
            let ctx = format!("groupe:dring-test;epoch:{epoch}");
            let s = epoch_secrets(&init, ctx.as_bytes()).unwrap();
            assert_ne!(s.next_initialization_secret, init, "chaîne qui avance");
            init = s.next_initialization_secret;
            epoch += 1;
        }
    }
}
