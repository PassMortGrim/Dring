//! Client MLS v1 : groupes avec arbre signé, commits et welcomes.
//!
//! Couche groupe posée sur les fondations de [crate::mls]. Chaque feuille
//! de l'arbre porte un KeyPackage signé Ed25519 (identité + clé HPKE) ;
//! les changements d'époque passent par des commits signés avec un chemin
//! de mise à jour (UpdatePath) chiffré en HPKE vers les copaths, et les
//! nouveaux membres reçoivent un welcome chiffré vers leur KeyPackage.
//!
//! Depuis le point 4b (docs/mls-pq.md), chaque groupe porte une
//! CIPHERSUITE (octet en tête des commits et welcomes, déduit de l'état
//! du groupe pour les messages 0x23, comme le GroupContext MLS) :
//! - 0 : suite classique v1 (X25519 HPKE, Ed25519 seul) ;
//! - 1 : PQ KEM (ML-KEM-768 déterministe dans l'arbre, Ed25519), feature
//!   cargo "pqmls" ;
//! - 2 : PQ KEM + signatures hybrides Ed25519 + ML-DSA (les DEUX
//!   exigées), feature cargo "pqmls-mldsa".
//!
//! L'octet de suite entre aussi dans le contexte de groupe (dérivation
//! des secrets d'époque). KEM et signatures sont deux axes distincts de
//! la ciphersuite (draft IETF draft-ietf-mls-pq-ciphersuites) : la suite
//! 1 garde Ed25519, la suite 2 ajoute ML-DSA sans rien retirer.
//!
//! Périmètre v1 honnête :
//! - secrets de nœuds dérivés en chaîne (HKDF) et clés HPKE dérivables ;
//! - résolution des nœuds : un nœud peuplé contribue sa clé publique, un
//!   nœud vide redescend vers les feuilles saines (permet à un membre
//!   fraîchement ajouté de décrypter les commits via sa propre feuille) ;
//! - messages de groupe chiffrés AES-256-GCM avec la clé d'époque
//!   (encryption_secret), signés par l'identité de l'expéditeur ;
//! - PAS ENCORE : format wire RFC 9420 octet pour octet, blanks partiels
//!   avec résolution complète, suppression de secrets à la retraite d'un
//!   membre (la feuille est vidée mais les nœuds parents gardent leurs
//!   clés), dedup des séquences. La capacité est fixe (puissance de 2).

use std::collections::HashMap;

#[cfg(feature = "pqmls-mldsa")]
use crate::crypto::pqsig;
#[cfg(feature = "pqmls-mldsa")]
use crate::crypto::prekeys;
#[cfg(feature = "pqmls")]
use crate::mls::pqsuite;
use crate::mls::{
    direct_path, epoch_secrets, hpke_open, hpke_seal, leaf_index, EpochSecrets, MlsError,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::{Hkdf, HkdfExtract};
use rand_core::{CryptoRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

pub const COMMIT_TAG: u8 = 0x21;
pub const WELCOME_TAG: u8 = 0x22;
pub const APP_TAG: u8 = 0x23;

const KIND_ADD: u8 = 1;
const KIND_UPDATE: u8 = 2;
const KIND_REMOVE: u8 = 3;

/// Ciphersuite MLS classique v1 : X25519 + AES-256-GCM + Ed25519.
pub const SUITE_CLASSIC: u8 = 0;
/// Ciphersuite PQ : ML-KEM-768 dans l'arbre, signatures Ed25519 seules.
pub const SUITE_PQ: u8 = 1;
/// Ciphersuite PQ à signatures hybrides : Ed25519 + ML-DSA-65 (deux exigées).
pub const SUITE_PQ_MLDSA: u8 = 2;

const KP_INFO: &[u8] = b"dring-mls-keypackage-v1";
const PATH_INFO: &[u8] = b"dring-mls-path-v1";
const UPDATE_INFO: &[u8] = b"dring-mls-update-v1";
const WELCOME_INFO: &[u8] = b"dring-mls-welcome-v1";
const NONCE_INFO: &[u8] = b"dring-mls-nonce-v1";

const APP_HEADER_LEN: usize = 1 + 32 + 8 + 8 + 4;
const MAX_CAPACITY: usize = 256;

/// Un ciphertext par nœud destinataire, pour chaque niveau de chemin.
/// Suite classique : (enc X25519 32 o, ct) ; suites PQ : (kem_ct 1088 o, ct).
type PathCiphertexts = Vec<Vec<(Vec<u8>, Vec<u8>)>>;

/// La ciphersuite est-elle compilée dans cette construction ?
fn suite_supported(suite: u8) -> bool {
    match suite {
        SUITE_CLASSIC => true,
        #[cfg(feature = "pqmls")]
        SUITE_PQ => true,
        #[cfg(feature = "pqmls-mldsa")]
        SUITE_PQ_MLDSA => true,
        _ => false,
    }
}

/// Longueur de la signature ML-DSA portée par les blobs de la suite
/// (0 sauf suite 2, où les DEUX signatures sont exigées).
fn suite_mldsa_len(suite: u8) -> usize {
    match suite {
        #[cfg(feature = "pqmls-mldsa")]
        SUITE_PQ_MLDSA => prekeys::MLDSA_SIG_BYTES,
        _ => 0,
    }
}

/// KeyPackage signé : identité Ed25519 + clé HPKE X25519 de feuille
/// (+ clé KEM ML-KEM et signatures hybrides en suites PQ).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackage {
    /// Clé publique d'identité (Ed25519).
    pub identity_pk: [u8; 32],
    /// Clé publique HPKE de la feuille (X25519).
    pub hpke_pk: [u8; 32],
    /// Signature Ed25519 de l'identité sur identite || hpke (|| suite
    /// || clé KEM || clé ML-DSA en suites PQ).
    pub signature: [u8; 64],
    /// Ciphersuite du groupe (0 classique, 1 PQ, 2 PQ + ML-DSA).
    pub suite: u8,
    /// Clé d'encapsulation ML-KEM-768 de la feuille (suites 1/2), dérivée
    /// de façon déterministe du secret de feuille.
    #[cfg(feature = "pqmls")]
    pub kem_pk: Vec<u8>,
    /// Clé publique ML-DSA-65 de l'identité (suite 2, exigée).
    #[cfg(feature = "pqmls-mldsa")]
    pub mldsa_pk: Option<[u8; prekeys::MLDSA_PK_BYTES]>,
    /// Signature ML-DSA du KeyPackage (suite 2, exigée).
    #[cfg(feature = "pqmls-mldsa")]
    pub mldsa_signature: Option<[u8; prekeys::MLDSA_SIG_BYTES]>,
}

impl KeyPackage {
    /// Matériau signé par les (deux) signatures du KeyPackage.
    fn signed_material(&self) -> Result<Vec<u8>, MlsError> {
        let mut msg = Vec::with_capacity(KP_INFO.len() + 96 + 1200);
        msg.extend_from_slice(KP_INFO);
        msg.extend_from_slice(&self.identity_pk);
        msg.extend_from_slice(&self.hpke_pk);
        #[cfg(feature = "pqmls")]
        if self.suite != SUITE_CLASSIC {
            msg.push(self.suite);
            msg.extend_from_slice(&self.kem_pk);
        }
        #[cfg(feature = "pqmls-mldsa")]
        if self.suite == SUITE_PQ_MLDSA {
            msg.extend_from_slice(self.mldsa_pk.as_ref().ok_or(MlsError::BadBlob)?);
        }
        Ok(msg)
    }

    /// Signe un KeyPackage de la suite classique (v1).
    pub fn sign(identity_sk: &[u8; 32], hpke_pk: [u8; 32]) -> Self {
        Self::sign_suite(identity_sk, hpke_pk, &[0u8; 32], SUITE_CLASSIC)
    }

    /// Signe un KeyPackage pour la ciphersuite donnée. En suites PQ, la
    /// clé KEM ML-KEM de la feuille est dérivée du secret de feuille
    /// (déterministe) ; en suite 2, les DEUX signatures (Ed25519 puis
    /// ML-DSA) sont produites (règle « deux signatures exigées »).
    pub fn sign_suite(
        identity_sk: &[u8; 32],
        hpke_pk: [u8; 32],
        leaf_sk: &[u8; 32],
        suite: u8,
    ) -> Self {
        assert!(suite_supported(suite), "ciphersuite MLS non compilée");
        let sk = SigningKey::from_bytes(identity_sk);
        let identity_pk = sk.verifying_key().to_bytes();
        #[cfg(feature = "pqmls")]
        let kem_pk = if suite == SUITE_CLASSIC {
            Vec::new()
        } else {
            pqsuite::kem_pk_of(leaf_sk).to_vec()
        };
        #[cfg(not(feature = "pqmls"))]
        let _ = leaf_sk;
        #[cfg(feature = "pqmls-mldsa")]
        let mldsa = if suite == SUITE_PQ_MLDSA {
            Some(pqsig::MldsaKeyPair::from_identity_secret(identity_sk))
        } else {
            None
        };
        let mut kp = Self {
            identity_pk,
            hpke_pk,
            signature: [0u8; 64],
            suite,
            #[cfg(feature = "pqmls")]
            kem_pk,
            #[cfg(feature = "pqmls-mldsa")]
            mldsa_pk: None,
            #[cfg(feature = "pqmls-mldsa")]
            mldsa_signature: None,
        };
        // La clé publique ML-DSA fait partie du matériau signé : elle doit
        // être posée AVANT le calcul des deux signatures (règle « deux
        // signatures exigées » de la suite 2).
        #[cfg(feature = "pqmls-mldsa")]
        if let Some(ref mldsa) = mldsa {
            kp.mldsa_pk = Some(mldsa.public_bytes());
        }
        let msg = kp.signed_material().expect("matériau de suite valide");
        kp.signature = sk.sign(&msg).to_bytes();
        #[cfg(feature = "pqmls-mldsa")]
        if let Some(ref mldsa) = mldsa {
            kp.mldsa_signature = Some(mldsa.sign(&msg));
        }
        kp
    }

    /// Vérifie les signatures du KeyPackage (les DEUX en suite 2).
    pub fn verify(&self) -> Result<(), MlsError> {
        if !suite_supported(self.suite) {
            return Err(MlsError::UnsupportedSuite);
        }
        let vk = VerifyingKey::from_bytes(&self.identity_pk).map_err(|_| MlsError::BadSignature)?;
        let msg = self.signed_material()?;
        vk.verify(&msg, &Signature::from_bytes(&self.signature))
            .map_err(|_| MlsError::BadSignature)?;
        #[cfg(feature = "pqmls-mldsa")]
        if self.suite == SUITE_PQ_MLDSA {
            // Règle « deux signatures exigées » : la signature ML-DSA doit
            // être présente et valide (pas de repli silencieux).
            let pk = self.mldsa_pk.as_ref().ok_or(MlsError::BadSignature)?;
            let sig = self.mldsa_signature.as_ref().ok_or(MlsError::BadSignature)?;
            if !pqsig::verify(pk, &msg, sig) {
                return Err(MlsError::BadSignature);
            }
        }
        Ok(())
    }

    /// Clé publique utilisée pour l'encapsulation vers cette feuille
    /// (X25519 en suite 0, ML-KEM en suites PQ).
    fn leaf_pk(&self) -> Vec<u8> {
        #[cfg(feature = "pqmls")]
        if self.suite != SUITE_CLASSIC {
            return self.kem_pk.clone();
        }
        self.hpke_pk.to_vec()
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.identity_pk);
        out.extend_from_slice(&self.hpke_pk);
        out.extend_from_slice(&self.signature);
        #[cfg(feature = "pqmls")]
        if self.suite != SUITE_CLASSIC {
            out.push(self.suite);
            out.extend_from_slice(&(self.kem_pk.len() as u16).to_be_bytes());
            out.extend_from_slice(&self.kem_pk);
            #[cfg(feature = "pqmls-mldsa")]
            if self.suite == SUITE_PQ_MLDSA {
                out.extend_from_slice(self.mldsa_pk.as_ref().expect("clé ML-DSA annoncée"));
                out.extend_from_slice(self.mldsa_signature.as_ref().expect("signature ML-DSA présente"));
            }
        }
    }

    fn decode(r: &mut Reader, suite: u8) -> Result<Self, MlsError> {
        // `mut` utile uniquement pour la branche PQ (clé KEM lue du wire).
        #[cfg_attr(not(feature = "pqmls"), allow(unused_mut))]
        let mut kp = Self {
            identity_pk: r.arr32()?,
            hpke_pk: r.arr32()?,
            signature: r.arr64()?,
            suite,
            #[cfg(feature = "pqmls")]
            kem_pk: Vec::new(),
            #[cfg(feature = "pqmls-mldsa")]
            mldsa_pk: None,
            #[cfg(feature = "pqmls-mldsa")]
            mldsa_signature: None,
        };
        #[cfg(feature = "pqmls")]
        if suite != SUITE_CLASSIC {
            if r.u8()? != suite {
                return Err(MlsError::BadBlob);
            }
            let len = r.u16()? as usize;
            kp.kem_pk = r.take(len)?.to_vec();
            #[cfg(feature = "pqmls-mldsa")]
            if suite == SUITE_PQ_MLDSA {
                kp.mldsa_pk = Some(r.arr_n::<{ prekeys::MLDSA_PK_BYTES }>()?);
                kp.mldsa_signature = Some(r.arr_n::<{ prekeys::MLDSA_SIG_BYTES }>()?);
            }
        }
        Ok(kp)
    }

    /// Encodage complet pour échange moteur : [suite][corps encode()].
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(129);
        out.push(self.suite);
        self.encode(&mut out);
        out
    }

    /// Décodage depuis [Self::to_bytes] (la suite est vérifiée d'abord).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlsError> {
        let (suite, body) = bytes.split_first().ok_or(MlsError::BadBlob)?;
        if !suite_supported(*suite) {
            return Err(MlsError::UnsupportedSuite);
        }
        let mut r = Reader::new(body);
        let kp = Self::decode(&mut r, *suite)?;
        r.done(body.len())?;
        Ok(kp)
    }
}

/// KeyPackage signé pour la suite donnée, clé HPKE (ou KEM en suites PQ)
/// dérivée du secret de feuille : cas d'usage moteur, la feuille est
/// déterministe et stable d'un lancement à l'autre.
pub fn leaf_key_package(identity_sk: &[u8; 32], leaf_sk: &[u8; 32], suite: u8) -> KeyPackage {
    KeyPackage::sign_suite(identity_sk, hpke_pk_of(leaf_sk), leaf_sk, suite)
}

#[derive(Clone)]
// Leaf porte un KeyPackage complet (dont la signature ML-DSA en suite 2),
// Blank est le cas dominant : une Box couterait une indirection a chaque
// acces d'arbre, on accepte la taille de variante.
#[allow(clippy::large_enum_variant)]
enum Node {
    Blank,
    Leaf(KeyPackage),
    Parent(Vec<u8>),
}

/// Type de changement porté par un commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    /// Ajout d'un membre sur une feuille libre.
    Add,
    /// Renouvellement des clés du signataire.
    Update,
    /// Retrait du membre visé (feuille vidée).
    Remove,
}

/// Ce qu'un commit appliqué a changé dans le groupe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitEvent {
    /// Feuille ajoutée.
    Added(usize),
    /// Feuille renouvelée (le signataire).
    Updated(usize),
    /// Feuille retirée.
    Removed(usize),
}

fn sibling_of(idx: usize) -> Option<usize> {
    if idx == 0 {
        return None;
    }
    let p = (idx - 1) / 2;
    let (left, right) = (2 * p + 1, 2 * p + 2);
    Some(if idx == left { right } else { left })
}

/// Résolution d'un nœud : les nœuds porteurs de clé qui le couvrent.
/// Un nœud peuplé (feuille ou parent avec clé) contribue lui-même ; un
/// nœud vide redescend vers ses enfants (feuilles saines au final).
fn resolution(tree: &[Node], idx: usize) -> Vec<usize> {
    match &tree[idx] {
        Node::Blank => {
            let mut out = Vec::new();
            let (l, r) = (2 * idx + 1, 2 * idx + 2);
            if l < tree.len() {
                out.extend(resolution(tree, l));
            }
            if r < tree.len() {
                out.extend(resolution(tree, r));
            }
            out
        }
        Node::Leaf(_) | Node::Parent(_) => vec![idx],
    }
}

fn node_pk(tree: &[Node], idx: usize) -> Result<Vec<u8>, MlsError> {
    match &tree[idx] {
        Node::Leaf(kp) => Ok(kp.leaf_pk()),
        Node::Parent(pk) => Ok(pk.clone()),
        Node::Blank => Err(MlsError::BadBlob),
    }
}

fn hpke_pk_of(sk: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*sk);
    *PublicKey::from(&secret).as_bytes()
}

/// Clé publique d'un nœud dérivée de son secret, selon la suite
/// (X25519 scalaire en suite 0, keygen ML-KEM déterministe en suites PQ).
fn pk_of(sk: &[u8; 32], suite: u8) -> Vec<u8> {
    #[cfg(not(feature = "pqmls"))]
    let _ = suite;
    #[cfg(feature = "pqmls")]
    if suite != SUITE_CLASSIC {
        return pqsuite::kem_pk_of(sk).to_vec();
    }
    hpke_pk_of(sk).to_vec()
}

/// Secret du nœud parent à partir du secret du nœud enfant.
fn path_expand(ps: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(ps).expect("prk de 32 octets valide");
    let mut out = [0u8; 32];
    hk.expand(PATH_INFO, &mut out).expect("longueur valide");
    out
}

fn message_nonce(enc_secret: &[u8; 32], seq: u64) -> [u8; 12] {
    let hk = Hkdf::<Sha256>::from_prk(enc_secret).expect("prk de 32 octets valide");
    let mut info = Vec::with_capacity(NONCE_INFO.len() + 8);
    info.extend_from_slice(NONCE_INFO);
    info.extend_from_slice(&seq.to_be_bytes());
    let mut n = [0u8; 12];
    hk.expand(&info, &mut n).expect("longueur valide");
    n
}

fn context_of(group_id: [u8; 32], epoch: u64, leaf_count: usize, suite: u8) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(45);
    ctx.extend_from_slice(&group_id);
    ctx.extend_from_slice(&epoch.to_be_bytes());
    ctx.extend_from_slice(&(leaf_count as u32).to_be_bytes());
    // La ciphersuite fait partie du contexte de groupe (depuis 4b).
    ctx.push(suite);
    ctx
}

fn level_aad(group_id: &[u8; 32], epoch: u64, level: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(41);
    aad.extend_from_slice(group_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.push(level as u8);
    aad
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], MlsError> {
        let end = self.p.checked_add(n).ok_or(MlsError::BadBlob)?;
        if end > self.b.len() {
            return Err(MlsError::BadBlob);
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, MlsError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, MlsError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, MlsError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, MlsError> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
    fn arr32(&mut self) -> Result<[u8; 32], MlsError> {
        let s = self.take(32)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(s);
        Ok(a)
    }
    fn arr64(&mut self) -> Result<[u8; 64], MlsError> {
        let s = self.take(64)?;
        let mut a = [0u8; 64];
        a.copy_from_slice(s);
        Ok(a)
    }
    /// Lit exactement N octets (clé et signature ML-DSA du KeyPackage,
    /// suite 2). N'est référencée que par le chemin pqmls-mldsa.
    #[cfg(feature = "pqmls-mldsa")]
    fn arr_n<const N: usize>(&mut self) -> Result<[u8; N], MlsError> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }
    fn done(&self, total: usize) -> Result<(), MlsError> {
        if self.p == total {
            Ok(())
        } else {
            Err(MlsError::BadBlob)
        }
    }
}

struct Commit {
    suite: u8,
    group_id: [u8; 32],
    new_epoch: u64,
    committer_leaf: usize,
    kind: ChangeKind,
    target_leaf: usize,
    added_kp: Option<KeyPackage>,
    new_kp: KeyPackage,
    path_pks: Vec<Vec<u8>>,
    cts: PathCiphertexts,
}

impl Commit {
    fn encode(&self, identity_sk: &[u8; 32]) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(COMMIT_TAG);
        b.push(self.suite);
        b.extend_from_slice(&self.group_id);
        b.extend_from_slice(&self.new_epoch.to_be_bytes());
        b.extend_from_slice(&(self.committer_leaf as u32).to_be_bytes());
        b.push(match self.kind {
            ChangeKind::Add => KIND_ADD,
            ChangeKind::Update => KIND_UPDATE,
            ChangeKind::Remove => KIND_REMOVE,
        });
        b.extend_from_slice(&(self.target_leaf as u32).to_be_bytes());
        if let Some(kp) = &self.added_kp {
            kp.encode(&mut b);
        }
        self.new_kp.encode(&mut b);
        b.push(self.path_pks.len() as u8);
        for pk in &self.path_pks {
            b.extend_from_slice(&(pk.len() as u16).to_be_bytes());
            b.extend_from_slice(pk);
        }
        for level in &self.cts {
            b.extend_from_slice(&(level.len() as u16).to_be_bytes());
            for (enc, ct) in level {
                b.extend_from_slice(&(enc.len() as u16).to_be_bytes());
                b.extend_from_slice(enc);
                b.extend_from_slice(&(ct.len() as u16).to_be_bytes());
                b.extend_from_slice(ct);
            }
        }
        let sig = SigningKey::from_bytes(identity_sk).sign(&b).to_bytes();
        b.extend_from_slice(&sig);
        #[cfg(feature = "pqmls-mldsa")]
        if self.suite == SUITE_PQ_MLDSA {
            // Deux signatures exigées : la ML-DSA couvre le corps plus la
            // signature Ed25519 (déjà inscrite ci-dessus).
            let mldsa = pqsig::MldsaKeyPair::from_identity_secret(identity_sk);
            b.extend_from_slice(&mldsa.sign(&b));
        }
        b
    }

    fn decode(blob: &[u8]) -> Result<Commit, MlsError> {
        if blob.len() < 64 + 42 || blob.first() != Some(&COMMIT_TAG) {
            return Err(MlsError::BadBlob);
        }
        let suite = blob[1];
        if !suite_supported(suite) {
            return Err(MlsError::UnsupportedSuite);
        }
        let mldsa_extra = suite_mldsa_len(suite);
        let body_len = blob.len() - 64 - mldsa_extra;
        let mut r = Reader::new(&blob[..body_len]);
        let _tag = r.u8()?;
        if r.u8()? != suite {
            return Err(MlsError::BadBlob);
        }
        let group_id = r.arr32()?;
        let new_epoch = r.u64()?;
        let committer_leaf = r.u32()? as usize;
        let kind = match r.u8()? {
            KIND_ADD => ChangeKind::Add,
            KIND_UPDATE => ChangeKind::Update,
            KIND_REMOVE => ChangeKind::Remove,
            _ => return Err(MlsError::BadBlob),
        };
        let target_leaf = r.u32()? as usize;
        let added_kp = if kind == ChangeKind::Add {
            Some(KeyPackage::decode(&mut r, suite)?)
        } else {
            None
        };
        let new_kp = KeyPackage::decode(&mut r, suite)?;
        let n_levels = r.u8()? as usize;
        let mut path_pks = Vec::with_capacity(n_levels);
        for _ in 0..n_levels {
            let len = r.u16()? as usize;
            path_pks.push(r.take(len)?.to_vec());
        }
        let mut cts = Vec::with_capacity(n_levels);
        for _ in 0..n_levels {
            let n = r.u16()? as usize;
            let mut level = Vec::with_capacity(n);
            for _ in 0..n {
                let enc_len = r.u16()? as usize;
                let enc = r.take(enc_len)?.to_vec();
                let len = r.u16()? as usize;
                level.push((enc, r.take(len)?.to_vec()));
            }
            cts.push(level);
        }
        r.done(body_len)?;
        Ok(Self {
            suite,
            group_id,
            new_epoch,
            committer_leaf,
            kind,
            target_leaf,
            added_kp,
            new_kp,
            path_pks,
            cts,
        })
    }
}

/// Groupe MLS v1 détenu par un membre.
pub struct MlsGroup {
    suite: u8,
    group_id: [u8; 32],
    epoch: u64,
    my_leaf: usize,
    tree: Vec<Node>,
    my_leaf_sk: [u8; 32],
    identity_sk: [u8; 32],
    known: HashMap<usize, [u8; 32]>,
    init_secret: [u8; 32],
    secrets: EpochSecrets,
    seq: u64,
}

impl MlsGroup {
    /// Crée le groupe (fondateur) et produit un welcome pour chaque autre
    /// membre. Un commit initial (renouvellement du fondateur) fixe
    /// l'époque 1 : l'état reçu par les membres via welcome est déjà
    /// l'état post-commit. La ciphersuite est figée à la création.
    pub fn new_group(
        suite: u8,
        group_id: [u8; 32],
        identity_sk: [u8; 32],
        my_leaf: usize,
        members: &[KeyPackage],
        capacity: usize,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(MlsGroup, Vec<Vec<u8>>), MlsError> {
        if !suite_supported(suite) {
            return Err(MlsError::UnsupportedSuite);
        }
        if members.is_empty()
            || my_leaf >= members.len()
            || capacity == 0
            || !capacity.is_power_of_two()
            || capacity < members.len()
            || capacity > MAX_CAPACITY
        {
            return Err(MlsError::InvalidLeafCount);
        }
        for kp in members {
            if kp.suite != suite {
                return Err(MlsError::BadBlob);
            }
            kp.verify()?;
        }
        let mut tree = vec![Node::Blank; 2 * capacity - 1];
        for (i, kp) in members.iter().enumerate() {
            tree[leaf_index(i, capacity)?] = Node::Leaf(kp.clone());
        }
        let mut init = [0u8; 32];
        rng.fill_bytes(&mut init);
        let secrets = epoch_secrets(&init, &context_of(group_id, 0, capacity, suite))?;
        let mut group = MlsGroup {
            suite,
            group_id,
            epoch: 0,
            my_leaf,
            tree,
            my_leaf_sk: [0u8; 32],
            identity_sk,
            known: HashMap::new(),
            init_secret: init,
            secrets,
            seq: 0,
        };
        group.issue_update(ChangeKind::Update, my_leaf, None, rng)?;
        let mut welcomes = Vec::new();
        for i in 0..capacity {
            if i == my_leaf {
                continue;
            }
            match &group.tree[leaf_index(i, capacity)?] {
                Node::Leaf(kp) => welcomes.push(group.welcome_for(i, kp, rng)?),
                // Feuille libre (capacité > membres) : rien à accueillir.
                Node::Blank | Node::Parent(_) => {}
            }
        }
        Ok((group, welcomes))
    }

    /// Rejoint le groupe à partir d'un welcome chiffré vers notre
    /// KeyPackage. Le secret de feuille est celui qui a servi à générer
    /// le KeyPackage (clé HPKE de feuille, ou graine de la clé KEM en
    /// suites PQ).
    pub fn join(
        welcome: &[u8],
        my_leaf_sk: [u8; 32],
        identity_sk: [u8; 32],
    ) -> Result<MlsGroup, MlsError> {
        let mut r = Reader::new(welcome);
        if r.u8()? != WELCOME_TAG {
            return Err(MlsError::BadBlob);
        }
        let suite = r.u8()?;
        if !suite_supported(suite) {
            return Err(MlsError::UnsupportedSuite);
        }
        let enc_len = r.u16()? as usize;
        let enc = r.take(enc_len)?.to_vec();
        let len = r.u16()? as usize;
        let ct = r.take(len)?.to_vec();
        r.done(welcome.len())?;
        let payload = match suite {
            #[cfg(feature = "pqmls")]
            s if s != SUITE_CLASSIC => pqsuite::open(&my_leaf_sk, &enc, WELCOME_INFO, b"", &ct)?,
            _ => {
                if enc.len() != 32 {
                    return Err(MlsError::BadBlob);
                }
                let mut enc32 = [0u8; 32];
                enc32.copy_from_slice(&enc);
                hpke_open(&my_leaf_sk, &enc32, WELCOME_INFO, b"", &ct)?
            }
        };
        let mut p = Reader::new(&payload);
        let group_id = p.arr32()?;
        let epoch = p.u64()?;
        let my_leaf = p.u32()? as usize;
        let leaf_count = p.u32()? as usize;
        let init_secret = p.arr32()?;
        if leaf_count == 0
            || !leaf_count.is_power_of_two()
            || leaf_count > MAX_CAPACITY
            || my_leaf >= leaf_count
        {
            return Err(MlsError::BadBlob);
        }
        let mut tree = Vec::with_capacity(2 * leaf_count - 1);
        for _ in 0..(2 * leaf_count - 1) {
            match p.u8()? {
                0 => tree.push(Node::Blank),
                1 => tree.push(Node::Leaf(KeyPackage::decode(&mut p, suite)?)),
                2 => {
                    let len = p.u16()? as usize;
                    tree.push(Node::Parent(p.take(len)?.to_vec()));
                }
                _ => return Err(MlsError::BadBlob),
            }
        }
        p.done(payload.len())?;
        let kp = match &tree[leaf_index(my_leaf, leaf_count)?] {
            Node::Leaf(kp) => kp,
            _ => return Err(MlsError::UnknownMember),
        };
        // Le welcome nous était destiné : la clé de feuille du KeyPackage
        // est bien la nôtre (X25519 en suite 0, ML-KEM dérivée en suites PQ).
        match suite {
            #[cfg(feature = "pqmls")]
            s if s != SUITE_CLASSIC => {
                if kp.leaf_pk() != pqsuite::kem_pk_of(&my_leaf_sk).to_vec() {
                    return Err(MlsError::BadSignature);
                }
            }
            _ => {
                if kp.hpke_pk != hpke_pk_of(&my_leaf_sk) {
                    return Err(MlsError::BadSignature);
                }
            }
        }
        let id_pk = SigningKey::from_bytes(&identity_sk).verifying_key().to_bytes();
        if kp.identity_pk != id_pk {
            return Err(MlsError::BadSignature);
        }
        for node in &tree {
            if let Node::Leaf(kp) = node {
                kp.verify()?;
            }
        }
        let secrets = epoch_secrets(&init_secret, &context_of(group_id, epoch, leaf_count, suite))?;
        Ok(MlsGroup {
            suite,
            group_id,
            epoch,
            my_leaf,
            tree,
            my_leaf_sk,
            identity_sk,
            known: HashMap::new(),
            init_secret,
            secrets,
            seq: 0,
        })
    }

    /// Ajoute un membre (KeyPackage signé) : renvoie (commit, welcome).
    /// Le commit doit être diffusé à tous les membres, le welcome au seul
    /// nouveau membre.
    pub fn add_member(
        &mut self,
        kp: KeyPackage,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Vec<u8>, Vec<u8>), MlsError> {
        if kp.suite != self.suite {
            return Err(MlsError::BadBlob);
        }
        kp.verify()?;
        for node in &self.tree {
            if let Node::Leaf(existing) = node {
                if existing.identity_pk == kp.identity_pk {
                    return Err(MlsError::DuplicateMember);
                }
            }
        }
        let leaf_count = self.leaf_count();
        let mut target = None;
        for i in 0..leaf_count {
            let n = leaf_index(i, leaf_count)?;
            if matches!(self.tree[n], Node::Blank) {
                target = Some(i);
                break;
            }
        }
        let target = target.ok_or(MlsError::GroupFull)?;
        let commit = self.issue_update(ChangeKind::Add, target, Some(kp.clone()), rng)?;
        let welcome = self.welcome_for(target, &kp, rng)?;
        Ok((commit, welcome))
    }

    /// Retire un membre : la feuille est vidée et le signataire se
    /// renouvelle (nouveau chemin de clés, nouvelle époque).
    pub fn remove_member(
        &mut self,
        leaf: usize,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, MlsError> {
        if leaf == self.my_leaf {
            return Err(MlsError::BadBlob);
        }
        let n = leaf_index(leaf, self.leaf_count())?;
        if !matches!(self.tree[n], Node::Leaf(_)) {
            return Err(MlsError::UnknownMember);
        }
        self.issue_update(ChangeKind::Remove, leaf, None, rng)
    }

    /// Renouvelle ses propres clés (forward secrecy) : commit à diffuser.
    pub fn self_update(&mut self, rng: &mut (impl CryptoRng + RngCore)) -> Result<Vec<u8>, MlsError> {
        self.issue_update(ChangeKind::Update, self.my_leaf, None, rng)
    }

    /// Applique un commit reçu (vérifié puis intégré à l'état local).
    pub fn apply_commit(&mut self, blob: &[u8]) -> Result<CommitEvent, MlsError> {
        let c = Commit::decode(blob)?;
        if c.suite != self.suite || c.group_id != self.group_id {
            return Err(MlsError::BadBlob);
        }
        if c.new_epoch != self.epoch + 1 {
            return Err(MlsError::WrongEpoch);
        }
        let leaf_count = self.leaf_count();
        if c.committer_leaf >= leaf_count || c.target_leaf >= leaf_count {
            return Err(MlsError::BadBlob);
        }
        if c.committer_leaf == self.my_leaf {
            // Notre propre commit nous reviendrait : déjà appliqué localement.
            return Err(MlsError::BadBlob);
        }
        // Identité du signataire via son ancienne feuille.
        let c_leaf_node = leaf_index(c.committer_leaf, leaf_count)?;
        let old_kp = match &self.tree[c_leaf_node] {
            Node::Leaf(kp) => kp.clone(),
            _ => return Err(MlsError::UnknownMember),
        };
        // Suite 2 : les DEUX signatures sont exigées (pas de repli).
        let mldsa_extra = suite_mldsa_len(self.suite);
        let signed_len = blob.len() - 64 - mldsa_extra;
        let vk = VerifyingKey::from_bytes(&old_kp.identity_pk).map_err(|_| MlsError::BadSignature)?;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&blob[signed_len..signed_len + 64]);
        let sig = Signature::from_bytes(&sig);
        vk.verify(&blob[..signed_len], &sig).map_err(|_| MlsError::BadSignature)?;
        #[cfg(feature = "pqmls-mldsa")]
        if self.suite == SUITE_PQ_MLDSA {
            let pk = old_kp.mldsa_pk.as_ref().ok_or(MlsError::BadSignature)?;
            let mut mldsa_sig = [0u8; prekeys::MLDSA_SIG_BYTES];
            mldsa_sig.copy_from_slice(&blob[blob.len() - prekeys::MLDSA_SIG_BYTES..]);
            if !pqsig::verify(pk, &blob[..signed_len + 64], &mldsa_sig) {
                return Err(MlsError::BadSignature);
            }
        }
        c.new_kp.verify()?;
        if let Some(kp) = &c.added_kp {
            kp.verify()?;
        }
        // Cohérence structurelle, résolutions calculées AVANT mutation.
        let mut c_nodes = vec![c_leaf_node];
        c_nodes.extend(direct_path(c.committer_leaf, leaf_count)?);
        if c.path_pks.len() != c_nodes.len() || c.cts.len() != c_nodes.len() {
            return Err(MlsError::BadBlob);
        }
        let mut res_per_level: Vec<Vec<usize>> = Vec::with_capacity(c_nodes.len());
        for (j, &n) in c_nodes.iter().enumerate() {
            let res = match sibling_of(n) {
                Some(k) => resolution(&self.tree, k),
                None => Vec::new(),
            };
            if res.len() != c.cts[j].len() {
                return Err(MlsError::BadBlob);
            }
            res_per_level.push(res);
        }
        // Point de divergence entre le chemin du signataire et le nôtre.
        let mut my_nodes = vec![leaf_index(self.my_leaf, leaf_count)?];
        my_nodes.extend(direct_path(self.my_leaf, leaf_count)?);
        let mut d = None;
        for (j, (&cn, &mn)) in c_nodes.iter().zip(my_nodes.iter()).enumerate() {
            if cn == mn {
                d = Some(j);
                break;
            }
        }
        let d = d.ok_or(MlsError::BadBlob)?;
        // Décryptage : le nœud qui nous couvre au niveau j (< d) est notre
        // propre ancêtre ; s'il est vide, la résolution redescend jusqu'à
        // notre feuille, dont nous connaissons toujours le secret.
        let my_leaf_node = my_nodes[0];
        let mut decrypted: Option<[u8; 32]> = None;
        'scan: for j in (0..d).rev() {
            for (pos, r) in res_per_level[j].iter().enumerate() {
                let sk = if *r == my_leaf_node {
                    self.my_leaf_sk
                } else {
                    match self.known.get(r) {
                        Some(s) => *s,
                        None => continue,
                    }
                };
                let (enc, ct) = &c.cts[j][pos];
                let aad = level_aad(&c.group_id, c.new_epoch, j);
                let ps_j = match c.suite {
                    #[cfg(feature = "pqmls")]
                    s if s != SUITE_CLASSIC => match pqsuite::open(&sk, enc, UPDATE_INFO, &aad, ct) {
                        Ok(v) => v,
                        Err(_) => continue,
                    },
                    _ => {
                        if enc.len() != 32 {
                            continue;
                        }
                        let mut enc32 = [0u8; 32];
                        enc32.copy_from_slice(enc);
                        match hpke_open(&sk, &enc32, UPDATE_INFO, &aad, ct) {
                            Ok(v) => v,
                            Err(_) => continue,
                        }
                    }
                };
                let mut cur = [0u8; 32];
                cur.copy_from_slice(&ps_j);
                for (j2, &n) in c_nodes.iter().enumerate().skip(j) {
                    if j2 > j {
                        cur = path_expand(&cur);
                    }
                    if pk_of(&cur, c.suite) != c.path_pks[j2] {
                        return Err(MlsError::BadBlob);
                    }
                    if j2 >= d {
                        self.known.insert(n, cur);
                    }
                }
                decrypted = Some(cur);
                break 'scan;
            }
        }
        let root_ps = decrypted.ok_or(MlsError::HpkeOpen)?;
        // Application de l'arbre public.
        match c.kind {
            ChangeKind::Add => {
                let n = leaf_index(c.target_leaf, leaf_count)?;
                if !matches!(self.tree[n], Node::Blank) {
                    return Err(MlsError::BadBlob);
                }
                let kp = c.added_kp.clone().ok_or(MlsError::BadBlob)?;
                self.tree[n] = Node::Leaf(kp);
            }
            ChangeKind::Remove => {
                let n = leaf_index(c.target_leaf, leaf_count)?;
                if !matches!(self.tree[n], Node::Leaf(_)) {
                    return Err(MlsError::BadBlob);
                }
                self.tree[n] = Node::Blank;
            }
            ChangeKind::Update => {}
        }
        self.tree[c_leaf_node] = Node::Leaf(c.new_kp.clone());
        for (j, &n) in c_nodes.iter().enumerate() {
            if j >= 1 {
                self.tree[n] = Node::Parent(c.path_pks[j].clone());
            }
        }
        self.rotate(c.new_epoch, &root_ps)?;
        Ok(match c.kind {
            ChangeKind::Add => CommitEvent::Added(c.target_leaf),
            ChangeKind::Update => CommitEvent::Updated(c.committer_leaf),
            ChangeKind::Remove => CommitEvent::Removed(c.target_leaf),
        })
    }

    /// Chiffre un message de groupe pour l'époque courante (signé).
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, MlsError> {
        let seq = self.seq;
        self.seq += 1;
        let mut header = Vec::with_capacity(APP_HEADER_LEN);
        header.push(APP_TAG);
        header.extend_from_slice(&self.group_id);
        header.extend_from_slice(&self.epoch.to_be_bytes());
        header.extend_from_slice(&seq.to_be_bytes());
        header.extend_from_slice(&(self.my_leaf as u32).to_be_bytes());
        let nonce = message_nonce(&self.secrets.encryption_secret, seq);
        let cipher =
            Aes256Gcm::new_from_slice(&self.secrets.encryption_secret).map_err(|_| MlsError::InvalidKeyLength)?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &header })
            .map_err(|_| MlsError::HpkeOpen)?;
        let mut blob = header;
        blob.extend_from_slice(&ct);
        let sig = SigningKey::from_bytes(&self.identity_sk).sign(&blob).to_bytes();
        blob.extend_from_slice(&sig);
        #[cfg(feature = "pqmls-mldsa")]
        if self.suite == SUITE_PQ_MLDSA {
            let mldsa = pqsig::MldsaKeyPair::from_identity_secret(&self.identity_sk);
            blob.extend_from_slice(&mldsa.sign(&blob));
        }
        Ok(blob)
    }

    /// Déchiffre un message de groupe. Renvoie (feuille expéditrice, clair).
    pub fn decrypt(&mut self, blob: &[u8]) -> Result<(usize, Vec<u8>), MlsError> {
        let mldsa_extra = suite_mldsa_len(self.suite);
        if blob.len() < APP_HEADER_LEN + 16 + 64 + mldsa_extra {
            return Err(MlsError::BadBlob);
        }
        let mut r = Reader::new(blob);
        if r.u8()? != APP_TAG {
            return Err(MlsError::BadBlob);
        }
        if r.arr32()? != self.group_id {
            return Err(MlsError::BadBlob);
        }
        let epoch = r.u64()?;
        if epoch != self.epoch {
            return Err(MlsError::WrongEpoch);
        }
        let seq = r.u64()?;
        let sender = r.u32()? as usize;
        let leaf_count = self.leaf_count();
        if sender >= leaf_count {
            return Err(MlsError::BadBlob);
        }
        let kp = match &self.tree[leaf_index(sender, leaf_count)?] {
            Node::Leaf(kp) => kp.clone(),
            _ => return Err(MlsError::UnknownMember),
        };
        let signed_len = blob.len() - 64 - mldsa_extra;
        let vk = VerifyingKey::from_bytes(&kp.identity_pk).map_err(|_| MlsError::BadSignature)?;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&blob[signed_len..signed_len + 64]);
        let sig = Signature::from_bytes(&sig);
        vk.verify(&blob[..signed_len], &sig).map_err(|_| MlsError::BadSignature)?;
        #[cfg(feature = "pqmls-mldsa")]
        if self.suite == SUITE_PQ_MLDSA {
            let pk = kp.mldsa_pk.as_ref().ok_or(MlsError::BadSignature)?;
            let mut mldsa_sig = [0u8; prekeys::MLDSA_SIG_BYTES];
            mldsa_sig.copy_from_slice(&blob[blob.len() - prekeys::MLDSA_SIG_BYTES..]);
            if !pqsig::verify(pk, &blob[..signed_len + 64], &mldsa_sig) {
                return Err(MlsError::BadSignature);
            }
        }
        let nonce = message_nonce(&self.secrets.encryption_secret, seq);
        let cipher =
            Aes256Gcm::new_from_slice(&self.secrets.encryption_secret).map_err(|_| MlsError::InvalidKeyLength)?;
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: &blob[APP_HEADER_LEN..signed_len], aad: &blob[..APP_HEADER_LEN] },
            )
            .map_err(|_| MlsError::HpkeOpen)?;
        Ok((sender, pt))
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn my_leaf(&self) -> usize {
        self.my_leaf
    }

    pub fn group_id(&self) -> [u8; 32] {
        self.group_id
    }

    pub fn leaf_count(&self) -> usize {
        (self.tree.len() + 1).div_ceil(2)
    }

    /// Ciphersuite du groupe (0 classique, 1 PQ, 2 PQ + ML-DSA).
    pub fn suite(&self) -> u8 {
        self.suite
    }

    /// KeyPackages des membres présents (feuilles non vides).
    pub fn members(&self) -> Vec<KeyPackage> {
        self.tree
            .iter()
            .filter_map(|n| match n {
                Node::Leaf(kp) => Some(kp.clone()),
                _ => None,
            })
            .collect()
    }

    // ------------------------------------------------------------------
    // Mécanique interne
    // ------------------------------------------------------------------

    fn welcome_for(
        &self,
        leaf: usize,
        recipient: &KeyPackage,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, MlsError> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&self.group_id);
        payload.extend_from_slice(&self.epoch.to_be_bytes());
        payload.extend_from_slice(&(leaf as u32).to_be_bytes());
        payload.extend_from_slice(&(self.leaf_count() as u32).to_be_bytes());
        payload.extend_from_slice(&self.init_secret);
        for node in &self.tree {
            match node {
                Node::Blank => payload.push(0),
                Node::Leaf(kp) => {
                    payload.push(1);
                    kp.encode(&mut payload);
                }
                Node::Parent(pk) => {
                    payload.push(2);
                    payload.extend_from_slice(&(pk.len() as u16).to_be_bytes());
                    payload.extend_from_slice(pk);
                }
            }
        }
        let (enc, ct) = match self.suite {
            #[cfg(feature = "pqmls")]
            s if s != SUITE_CLASSIC => {
                pqsuite::seal(&recipient.leaf_pk(), WELCOME_INFO, b"", &payload, rng)?
            }
            _ => {
                let pk = recipient.leaf_pk();
                if pk.len() != 32 {
                    return Err(MlsError::BadBlob);
                }
                let mut pk32 = [0u8; 32];
                pk32.copy_from_slice(&pk);
                let sealed = hpke_seal(&pk32, WELCOME_INFO, b"", &payload, rng)?;
                (sealed.enc.to_vec(), sealed.ct)
            }
        };
        let mut out = Vec::with_capacity(6 + enc.len() + ct.len());
        out.push(WELCOME_TAG);
        out.push(self.suite);
        out.extend_from_slice(&(enc.len() as u16).to_be_bytes());
        out.extend_from_slice(&enc);
        out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Produit un commit (renouvellement de notre chemin de clés) et
    /// l'applique localement.
    fn issue_update(
        &mut self,
        kind: ChangeKind,
        target: usize,
        added_kp: Option<KeyPackage>,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, MlsError> {
        let leaf_count = self.leaf_count();
        let mut ps = [0u8; 32];
        rng.fill_bytes(&mut ps);
        let new_kp = KeyPackage::sign_suite(&self.identity_sk, hpke_pk_of(&ps), &ps, self.suite);
        let mut nodes = vec![leaf_index(self.my_leaf, leaf_count)?];
        nodes.extend(direct_path(self.my_leaf, leaf_count)?);
        let mut secrets = vec![ps];
        let mut pks = vec![pk_of(&ps, self.suite)];
        let mut cur = ps;
        for _ in 1..nodes.len() {
            cur = path_expand(&cur);
            secrets.push(cur);
            pks.push(pk_of(&cur, self.suite));
        }
        let new_epoch = self.epoch + 1;
        let mut cts: PathCiphertexts = Vec::with_capacity(nodes.len());
        for (j, &n) in nodes.iter().enumerate() {
            let mut level = Vec::new();
            if let Some(k) = sibling_of(n) {
                for r in resolution(&self.tree, k) {
                    let pk = node_pk(&self.tree, r)?;
                    let aad = level_aad(&self.group_id, new_epoch, j);
                    let pair = match self.suite {
                        #[cfg(feature = "pqmls")]
                        s if s != SUITE_CLASSIC => {
                            pqsuite::seal(&pk, UPDATE_INFO, &aad, &secrets[j], rng)?
                        }
                        _ => {
                            let mut pk32 = [0u8; 32];
                            pk32.copy_from_slice(&pk);
                            let sealed = hpke_seal(&pk32, UPDATE_INFO, &aad, &secrets[j], rng)?;
                            (sealed.enc.to_vec(), sealed.ct)
                        }
                    };
                    level.push(pair);
                }
            }
            cts.push(level);
        }
        let commit = Commit {
            suite: self.suite,
            group_id: self.group_id,
            new_epoch,
            committer_leaf: self.my_leaf,
            kind,
            target_leaf: target,
            added_kp,
            new_kp,
            path_pks: pks,
            cts,
        };
        let blob = commit.encode(&self.identity_sk);
        self.apply_own(&commit, &secrets)?;
        Ok(blob)
    }

    /// Application locale par le signataire (il connaît tout son chemin).
    fn apply_own(&mut self, c: &Commit, secrets: &[[u8; 32]]) -> Result<CommitEvent, MlsError> {
        let leaf_count = self.leaf_count();
        match c.kind {
            ChangeKind::Add => {
                let n = leaf_index(c.target_leaf, leaf_count)?;
                if !matches!(self.tree[n], Node::Blank) {
                    return Err(MlsError::BadBlob);
                }
                let kp = c.added_kp.clone().ok_or(MlsError::BadBlob)?;
                self.tree[n] = Node::Leaf(kp);
            }
            ChangeKind::Remove => {
                let n = leaf_index(c.target_leaf, leaf_count)?;
                if !matches!(self.tree[n], Node::Leaf(_)) {
                    return Err(MlsError::BadBlob);
                }
                self.tree[n] = Node::Blank;
            }
            ChangeKind::Update => {}
        }
        let mut nodes = vec![leaf_index(self.my_leaf, leaf_count)?];
        nodes.extend(direct_path(self.my_leaf, leaf_count)?);
        if nodes.len() != c.path_pks.len() || secrets.len() != nodes.len() {
            return Err(MlsError::BadBlob);
        }
        self.tree[nodes[0]] = Node::Leaf(c.new_kp.clone());
        for j in 1..nodes.len() {
            self.tree[nodes[j]] = Node::Parent(c.path_pks[j].clone());
            self.known.insert(nodes[j], secrets[j]);
        }
        self.my_leaf_sk = secrets[0];
        let root = *secrets.last().ok_or(MlsError::BadBlob)?;
        self.rotate(c.new_epoch, &root)?;
        Ok(match c.kind {
            ChangeKind::Add => CommitEvent::Added(c.target_leaf),
            ChangeKind::Update => CommitEvent::Updated(self.my_leaf),
            ChangeKind::Remove => CommitEvent::Removed(c.target_leaf),
        })
    }

    /// Avance d'une époque : init = Extract(init, secret de racine).
    fn rotate(&mut self, new_epoch: u64, root_secret: &[u8; 32]) -> Result<(), MlsError> {
        let mut ex = HkdfExtract::<Sha256>::new(Some(&self.init_secret));
        ex.input_ikm(root_secret);
        let (prk, _) = ex.finalize();
        self.init_secret = prk.into();
        self.epoch = new_epoch;
        self.secrets = epoch_secrets(&self.init_secret, &self.context())?;
        self.seq = 0;
        Ok(())
    }

    fn context(&self) -> Vec<u8> {
        context_of(self.group_id, self.epoch, self.leaf_count(), self.suite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn ident(seed: u8) -> ([u8; 32], KeyPackage, [u8; 32]) {
        let identity = [seed; 32];
        let leaf_sk = [seed.wrapping_mul(31).wrapping_add(7); 32];
        let kp = KeyPackage::sign(&identity, hpke_pk_of(&leaf_sk));
        (identity, kp, leaf_sk)
    }

    /// Identité + KeyPackage pour une suite PQ (clé KEM dérivée du secret
    /// de feuille, signatures hybrides en suite 2).
    #[cfg(feature = "pqmls")]
    fn ident_suite(seed: u8, suite: u8) -> ([u8; 32], KeyPackage, [u8; 32]) {
        let identity = [seed; 32];
        let leaf_sk = [seed.wrapping_mul(31).wrapping_add(7); 32];
        let kp = KeyPackage::sign_suite(&identity, hpke_pk_of(&leaf_sk), &leaf_sk, suite);
        (identity, kp, leaf_sk)
    }

    #[test]
    fn group_lifecycle() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident(1);
        let (id1, kp1, sk1) = ident(2);
        let (id2, kp2, sk2) = ident(3);
        let (id3, kp3, sk3) = ident(4);
        let gid = [9u8; 32];

        let (mut g0, welcomes) =
            MlsGroup::new_group(SUITE_CLASSIC, gid, id0, 0, &[kp0, kp1, kp2], 4, &mut rng).unwrap();
        assert_eq!(welcomes.len(), 2);
        let mut g1 = MlsGroup::join(&welcomes[0], sk1, id1).unwrap();
        let mut g2 = MlsGroup::join(&welcomes[1], sk2, id2).unwrap();
        assert_eq!(g0.epoch(), 1);
        assert_eq!(g0.suite(), SUITE_CLASSIC);
        assert_eq!(g1.epoch(), g0.epoch());
        assert_eq!(g2.epoch(), g0.epoch());

        // Messages croisés à l'époque 1.
        let m0 = g0.encrypt(b"bonjour le groupe").unwrap();
        let (sender, pt) = g1.decrypt(&m0).unwrap();
        assert_eq!(sender, 0);
        assert_eq!(pt.as_slice(), b"bonjour le groupe".as_slice());
        g2.decrypt(&m0).unwrap();
        let m1 = g1.encrypt(b"coucou").unwrap();
        g0.decrypt(&m1).unwrap();
        g2.decrypt(&m1).unwrap();
        assert_eq!(g2.decrypt(&m1).unwrap().0, 1);

        // Ajout d'un troisième membre.
        let (commit, w3) = g0.add_member(kp3, &mut rng).unwrap();
        assert!(matches!(g1.apply_commit(&commit).unwrap(), CommitEvent::Added(3)));
        g2.apply_commit(&commit).unwrap();
        let mut g3 = MlsGroup::join(&w3, sk3, id3).unwrap();
        assert_eq!(g3.epoch(), g0.epoch());
        let m3 = g3.encrypt(b"je arrive").unwrap();
        g0.decrypt(&m3).unwrap();
        g1.decrypt(&m3).unwrap();
        g2.decrypt(&m3).unwrap();
        assert_eq!(g2.decrypt(&m3).unwrap().0, 3);

        // Renouvellement de g1 : les autres suivent, l'ancien message
        // d'époque est rejeté.
        let commit = g1.self_update(&mut rng).unwrap();
        assert!(matches!(g0.apply_commit(&commit).unwrap(), CommitEvent::Updated(1)));
        g2.apply_commit(&commit).unwrap();
        g3.apply_commit(&commit).unwrap();
        assert_eq!(g0.epoch(), g3.epoch());
        assert!(matches!(g2.decrypt(&m3), Err(MlsError::WrongEpoch)));
        let m1b = g1.encrypt(b"apres rekey").unwrap();
        for g in [&mut g0, &mut g2, &mut g3] {
            g.decrypt(&m1b).unwrap();
        }

        // Retrait de g1 : ses messages suivants sont rejetés partout.
        let commit = g0.remove_member(1, &mut rng).unwrap();
        assert!(matches!(g2.apply_commit(&commit).unwrap(), CommitEvent::Removed(1)));
        g3.apply_commit(&commit).unwrap();
        assert_eq!(g2.members().len(), 3);
        let m1c = g1.encrypt(b"encore la").unwrap();
        assert!(matches!(g2.decrypt(&m1c), Err(MlsError::WrongEpoch)));
        let m3b = g3.encrypt(b"on continue").unwrap();
        g0.decrypt(&m3b).unwrap();
        g2.decrypt(&m3b).unwrap();
    }

    #[test]
    fn commits_and_packages_reject_forgery() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident(1);
        let (id1, kp1, sk1) = ident(2);
        let (mut g0, welcomes) =
            MlsGroup::new_group(SUITE_CLASSIC, [5u8; 32], id0, 0, &[kp0, kp1], 2, &mut rng).unwrap();
        let mut g1 = MlsGroup::join(&welcomes[0], sk1, id1).unwrap();

        // Commit dont la signature est altérée : rejeté, mais le commit
        // légitime correspondant reste applicable (mêmes epoch).
        let commit = g0.self_update(&mut rng).unwrap();
        let mut falsifie = commit.clone();
        let n = falsifie.len();
        falsifie[n - 1] ^= 1;
        assert!(matches!(g1.apply_commit(&falsifie), Err(MlsError::BadSignature)));
        assert!(matches!(g1.apply_commit(&commit), Ok(_)));

        // KeyPackage forgé (signature invalide) refusé à l'ajout.
        let mut bad = KeyPackage::sign(&id0, hpke_pk_of(&[3u8; 32]));
        bad.signature[0] ^= 1;
        assert!(matches!(g0.add_member(bad, &mut rng), Err(MlsError::BadSignature)));

        // Mauvaise époque : rejouer un vieux commit échoue.
        let old = g0.self_update(&mut rng).unwrap();
        let newer = g0.self_update(&mut rng).unwrap();
        assert!(matches!(g1.apply_commit(&old), Ok(_)) || g1.epoch() == 1);
        g1.apply_commit(&newer).unwrap();
        assert!(matches!(g1.apply_commit(&old), Err(MlsError::WrongEpoch)));
    }

    #[test]
    fn group_full_and_duplicate() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident(1);
        let (_, kp1, _) = ident(2);
        let (mut g, _) =
            MlsGroup::new_group(SUITE_CLASSIC, [7u8; 32], id0, 0, &[kp0, kp1.clone()], 2, &mut rng).unwrap();
        assert!(matches!(g.add_member(kp1, &mut rng), Err(MlsError::DuplicateMember)));
        // Capacité 2, deux membres : plus aucune feuille libre.
        let (_, kp2, _) = ident(3);
        assert!(matches!(g.add_member(kp2, &mut rng), Err(MlsError::GroupFull)));
    }

    #[test]
    fn unsupported_suite_rejected() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident(1);
        // Suite 1 avec des KeyPackages classiques : refus propre
        // (ciphersuite non compilée, ou mélange de suites).
        let res = MlsGroup::new_group(SUITE_PQ, [3u8; 32], id0, 0, &[kp0], 2, &mut rng);
        #[cfg(not(feature = "pqmls"))]
        assert!(matches!(res, Err(MlsError::UnsupportedSuite)));
        #[cfg(feature = "pqmls")]
        assert!(matches!(res, Err(MlsError::BadBlob)));
    }

    // ------------------------------------------------------------------
    // Ciphersuite PQ (feature "pqmls") : ML-KEM-768 dans l'arbre.
    // ------------------------------------------------------------------

    #[cfg(feature = "pqmls")]
    #[test]
    fn pq_suite_lifecycle() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident_suite(1, SUITE_PQ);
        let (id1, kp1, sk1) = ident_suite(2, SUITE_PQ);
        let (id2, kp2, sk2) = ident_suite(3, SUITE_PQ);
        let (id3, kp3, sk3) = ident_suite(4, SUITE_PQ);
        let gid = [11u8; 32];

        let (mut g0, welcomes) =
            MlsGroup::new_group(SUITE_PQ, gid, id0, 0, &[kp0, kp1, kp2], 4, &mut rng).unwrap();
        assert_eq!(welcomes.len(), 2);
        let mut g1 = MlsGroup::join(&welcomes[0], sk1, id1).unwrap();
        let mut g2 = MlsGroup::join(&welcomes[1], sk2, id2).unwrap();
        assert_eq!(g0.suite(), SUITE_PQ);
        assert_eq!(g1.suite(), SUITE_PQ);

        // Messages croisés.
        let m0 = g0.encrypt(b"bonjour pq").unwrap();
        let (sender, pt) = g1.decrypt(&m0).unwrap();
        assert_eq!(sender, 0);
        assert_eq!(pt.as_slice(), b"bonjour pq".as_slice());
        g2.decrypt(&m0).unwrap();

        // Commit PQ : UpdatePath chiffré en ML-KEM, vérifié par tous.
        let (commit, w3) = g0.add_member(kp3, &mut rng).unwrap();
        assert!(matches!(g1.apply_commit(&commit).unwrap(), CommitEvent::Added(3)));
        g2.apply_commit(&commit).unwrap();
        let mut g3 = MlsGroup::join(&w3, sk3, id3).unwrap();
        let m1 = g1.encrypt(b"apres ajout").unwrap();
        for g in [&mut g0, &mut g2, &mut g3] {
            g.decrypt(&m1).unwrap();
        }

        // Renouvellement : le chemin PQ est re-dérivé par tous les membres.
        let commit = g2.self_update(&mut rng).unwrap();
        g0.apply_commit(&commit).unwrap();
        g1.apply_commit(&commit).unwrap();
        g3.apply_commit(&commit).unwrap();
        let m2 = g2.encrypt(b"apres rekey pq").unwrap();
        for g in [&mut g0, &mut g1, &mut g3] {
            g.decrypt(&m2).unwrap();
        }
    }

    // ------------------------------------------------------------------
    // Ciphersuite PQ + ML-DSA (feature "pqmls-mldsa") : deux signatures
    // exigées sur KeyPackages, commits et messages.
    // ------------------------------------------------------------------

    #[cfg(feature = "pqmls-mldsa")]
    #[test]
    fn pq_mldsa_suite_lifecycle() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident_suite(1, SUITE_PQ_MLDSA);
        let (id1, kp1, sk1) = ident_suite(2, SUITE_PQ_MLDSA);
        let gid = [12u8; 32];

        let (mut g0, welcomes) =
            MlsGroup::new_group(SUITE_PQ_MLDSA, gid, id0, 0, &[kp0, kp1], 2, &mut rng).unwrap();
        assert_eq!(welcomes.len(), 1);
        let mut g1 = MlsGroup::join(&welcomes[0], sk1, id1).unwrap();
        assert_eq!(g0.suite(), SUITE_PQ_MLDSA);
        assert_eq!(g1.suite(), SUITE_PQ_MLDSA);

        // Message croisé, double signature vérifiée des deux côtés.
        let m0 = g0.encrypt(b"deux signatures").unwrap();
        let (sender, pt) = g1.decrypt(&m0).unwrap();
        assert_eq!(sender, 0);
        assert_eq!(pt.as_slice(), b"deux signatures".as_slice());

        // Commit double-signé, vérifié par le pair.
        let commit = g0.self_update(&mut rng).unwrap();
        assert!(matches!(g1.apply_commit(&commit).unwrap(), CommitEvent::Updated(0)));
        let m1 = g0.encrypt(b"apres rekey").unwrap();
        g1.decrypt(&m1).unwrap();
    }

    #[cfg(feature = "pqmls-mldsa")]
    #[test]
    fn pq_mldsa_rejects_forgery_and_stripping() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident_suite(1, SUITE_PQ_MLDSA);
        let (id1, kp1, sk1) = ident_suite(2, SUITE_PQ_MLDSA);
        let (mut g0, welcomes) =
            MlsGroup::new_group(SUITE_PQ_MLDSA, [13u8; 32], id0, 0, &[kp0, kp1], 2, &mut rng).unwrap();
        let mut g1 = MlsGroup::join(&welcomes[0], sk1, id1).unwrap();

        // KeyPackage sans signature ML-DSA : rejeté (deux exigées).
        let (_, kp2, _) = ident_suite(3, SUITE_PQ_MLDSA);
        let mut ampute_kp = kp2;
        ampute_kp.mldsa_signature = None;
        assert!(matches!(ampute_kp.verify(), Err(MlsError::BadSignature)));
        assert!(matches!(g0.add_member(ampute_kp, &mut rng), Err(MlsError::BadSignature)));

        // Message dont la signature ML-DSA est altérée : rejeté.
        let m0 = g0.encrypt(b"integre").unwrap();
        let mut mauvais = m0.clone();
        let n = mauvais.len();
        mauvais[n - 1] ^= 1;
        assert!(matches!(g1.decrypt(&mauvais), Err(MlsError::BadSignature)));

        // Commit dont la signature Ed25519 est altérée : rejeté.
        let commit = g0.self_update(&mut rng).unwrap();
        let mut ed_tampon = commit.clone();
        let m = ed_tampon.len() - prekeys::MLDSA_SIG_BYTES;
        ed_tampon[m - 1] ^= 1;
        assert!(matches!(g1.apply_commit(&ed_tampon), Err(MlsError::BadSignature)));
        // Commit amputé de sa signature ML-DSA : malformé (longueur).
        let ampute = &commit[..commit.len() - prekeys::MLDSA_SIG_BYTES];
        assert!(matches!(g1.apply_commit(ampute), Err(MlsError::BadBlob)));
        // Le commit légitime reste applicable.
        assert!(matches!(g1.apply_commit(&commit), Ok(_)));
    }
}
