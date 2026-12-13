//! Assemblage du moteur Dring : le client complet.
//!
//! `DringEngine` relie identités, Double Ratchet, file d'envoi et boîte de
//! réception en une machine à états unique, indépendante des transports :
//! elle produit des enveloppes à remettre au transport choisi (TCP, Tor,
//! P2P local, mesh) et accepte les enveloppes reçues de n'importe lequel.
//!
//! Établissement de session (X3DH, spéc Signal section 3) :
//! 1. chaque identité publie un bundle signé : clé Ed25519 + clé X25519
//!    statique (IK) + Signed PreKey (SPK, signée par l'identité) + une
//!    One-Time PreKey (OPK) ;
//! 2. l'initiateur génère une clé éphémère et calcule
//!    DH1 = DH(IKa, SPKb), DH2 = DH(EKa, IKb), DH3 = DH(EKa, SPKb),
//!    DH4 = DH(EKa, OPKb) si une OPK est disponible ;
//! 3. SK = HKDF(F || DH1..DH4), F = 32 octets nuls (préfixe X25519) ;
//! 4. la SessionRequest porte l'éphémère signée par l'identité Ed25519 et
//!    l'identifiant d'OPK utilisé : le pair vérifie, recalcule SK, consomme
//!    son OPK et ouvre sa session (la SPK sert de clé de ratchet initiale
//!    côté répondeur, comme dans la spéc).
//!
//! La consommation unique des OPK donne la confidentialité forward pour
//! les sessions initiées hors ligne ; sans OPK disponible, X3DH reste
//! défini (DH1-DH3). La vérification hors bande des clés publiques (QR,
//! nombre de sécurité crypto/safety.rs) reste recommandée.
//!
//! Format filaire des messages (à l'intérieur de l'enveloppe, donc invisible
//! des relais) :
//!   0x01 SessionRequest : [0x01][sender 32][eph 32][sig 64][opk 8]
//!   [header][ct]
//!   0x03 SessionRequest PQXDH : idem 0x01 + ciphertext ML-KEM-768 (1088
//!   octets, feature "pq") après l'en-tête : le secret KEM est mélangé
//!   aux DH1..DH4 (SK) et à la première chaîne du ratchet hybride.
//!   0x04 SessionRequest PQXDH hybride : idem 0x03 + signature ML-DSA-65
//!   (3309 octets, feature "pqsig") insérée après la signature Ed25519,
//!   avant l'identifiant d'OPK. 0x05 : idem 0x01 + signature ML-DSA.
//!   0x02 Data           : [0x02][sender 32][header][ct]
//!
//!   En-tête de ratchet (longueur variable, octet de fanions) : [dh 32]
//!   [pn 4][n 4][fanions 1][clé KEM 1184 ?][ciphertext KEM 1088 ?]. En
//!   ratchet hybride (feature "pq"), chaque clé de ratchet porte une
//!   paire ML-KEM : l'émetteur annonce sa clé KEM et répète le
//!   ciphertext KEM de l'époque dans chaque en-tête (pertes tolérées).
//!
//! Les messages de groupe (payload 0x10, décodé dans engine/groups.rs)
//! circulent dans ces enveloppes, chiffrés pairwise pour chaque membre.
//! L'identité de l'expéditeur est portée dans le message (visible du
//! destinataire uniquement) tandis que le champ sender de l'enveloppe peut
//! être scellé (sealed sender) : les relais ne voient aucun identité.

use std::collections::{HashMap, HashSet};

pub mod files;
pub mod groups;
pub mod mls;
pub mod persist;

use groups::{Group, GROUP_TAG};
use crate::mls_group;

use crate::crypto::ratchet::{Header, Session};
use crate::crypto::keys;
use crate::crypto::prekeys;
use crate::crypto::safety;
#[cfg(feature = "pq")]
use crate::crypto::pqx;
#[cfg(feature = "pqsig")]
use crate::crypto::pqsig;
use crate::sync::envelope::Envelope;
use crate::sync::mailbox::Mailbox;
use crate::sync::outbox::Outbox;

/// Durée de vie par défaut d'un message (7 jours, purge RGPD).
pub const MESSAGE_TTL_SECS: u64 = 7 * 24 * 3600;

/// Arrondi des horodatages visibles au transport (relais, boîtes) : la
/// seconde d'émission réelle n'est jamais révélée, seulement la minute.
/// Réduit la corrélation temporelle côté serveur.
pub const TS_ROUNDING_SECS: u64 = 60;

/// Arrondit un horodatage au multiple de TS_ROUNDING_SECS inférieur.
fn horodatage_arrondi(now: u64) -> u64 {
    now - now % TS_ROUNDING_SECS
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("unknown contact")]
    UnknownContact,
    #[error("authentication failed")]
    Authentication,
    #[error("malformed message")]
    Malformed,
    #[error("envelope not addressed to this engine")]
    NotForMe,
    #[error("no session with this peer")]
    NoSession,
    #[error("envelope expired")]
    Expired,
    #[error("crypto operation failed")]
    Crypto,
    #[error("prekey inconnue ou déjà consommée")]
    Prekey,
    #[error("groupe inconnu")]
    UnknownGroup,
    #[error("message de groupe déjà reçu")]
    Duplicate,
    #[error("fichier trop grand (max {max} octets)")]
    FileTooLarge { max: usize },
    #[error("trop de transferts de fichiers en cours")]
    AttachmentOverflow,
    #[error("message post-quantique reçu mais la feature pq est désactivée")]
    PqUnsupported,
    #[error("message hybride ML-DSA reçu mais la feature pqsig est désactivée")]
    PqSigUnsupported,
    #[error("MLS : {0}")]
    Mls(#[from] crate::mls::MlsError),
    #[error("membre MLS inconnu")]
    MlsUnknownMember,
    #[error("snapshot du moteur invalide ou incompatible (features)")]
    Snapshot,
}

/// Bundle public d'identité, à partager par QR code ou lien d'invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityBundle {
    /// Clé publique Ed25519 (identité).
    pub identity: [u8; 32],
    /// Clé publique X25519 statique (IK, échange de clés X3DH).
    pub dh_static: [u8; 32],
    /// Signature Ed25519 de `dh_static` par `identity`.
    pub signature: [u8; 64],
    /// Clé publique du Signed PreKey (clé de ratchet initiale du répondeur).
    pub signed_prekey: [u8; 32],
    /// Signature Ed25519 de `signed_prekey` (et de la clé KEM associée
    /// quand la feature "pq" est active) par `identity`.
    pub signed_prekey_signature: [u8; 64],
    /// Clé d'encapsulation ML-KEM-768 associée à la Signed PreKey
    /// (X3DH hybride PQXDH, feature "pq") ; None en classique.
    #[cfg(feature = "pq")]
    pub kem_spk: Option<[u8; prekeys::KEM_PK_BYTES]>,
    /// Clé publique ML-DSA-65 de l'identité (signatures hybrides,
    /// feature "pqsig") ; None en Ed25519 seul.
    #[cfg(feature = "pqsig")]
    pub mldsa_pk: Option<[u8; prekeys::MLDSA_PK_BYTES]>,
    /// Signature ML-DSA de la clé statique (feature "pqsig").
    #[cfg(feature = "pqsig")]
    pub mldsa_signature: Option<[u8; prekeys::MLDSA_SIG_BYTES]>,
    /// Signature ML-DSA de la SPK (et de la clé KEM associée quand la
    /// feature "pq" est active), même matériau que la signature Ed25519
    /// (feature "pqsig").
    #[cfg(feature = "pqsig")]
    pub mldsa_spk_signature: Option<[u8; prekeys::MLDSA_SIG_BYTES]>,
    /// One-Time PreKey proposée par ce bundle : (clé publique, identifiant).
    /// Consommée une seule fois, à l'établissement de session.
    pub one_time_prekey: Option<([u8; 32], u64)>,
}

/// Contact vérifié (bundle authentifié).
#[derive(Clone, Copy, Debug)]
pub struct Contact {
    pub identity: [u8; 32],
    pub dh_static: [u8; 32],
    pub signed_prekey: [u8; 32],
    #[cfg(feature = "pq")]
    pub kem_spk: Option<[u8; prekeys::KEM_PK_BYTES]>,
    /// Clé ML-DSA du contact (règle « deux signatures exigées »).
    #[cfg(feature = "pqsig")]
    pub mldsa_pk: Option<[u8; prekeys::MLDSA_PK_BYTES]>,
    pub one_time_prekey: Option<([u8; 32], u64)>,
}

/// Message applicatif sérialisable.
#[derive(Clone, Debug)]
// La SessionRequest PQXDH porte le ciphertext ML-KEM (1088 octets) :
// l'énum est transitoire (sérialisée aussitôt), l'écart de taille est voulu.
#[allow(clippy::large_enum_variant)]
pub enum EngineMessage {
    SessionRequest {
        sender: [u8; 32],
        eph_pub: [u8; 32],
        signature: [u8; 64],
        /// Identifiant de la One-Time PreKey utilisée (0 : aucune).
        opk_id: u64,
        /// Ciphertext ML-KEM-768 (X3DH hybride PQXDH ; Some = version 0x03).
        kem_ct: Option<[u8; prekeys::KEM_CT_BYTES]>,
        /// Signature ML-DSA-65 de l'éphémère (signatures hybrides,
        /// feature "pqsig") ; None en Ed25519 seul.
        mldsa_signature: Option<[u8; prekeys::MLDSA_SIG_BYTES]>,
        header: Header,
        ciphertext: Vec<u8>,
    },
    Data {
        sender: [u8; 32],
        header: Header,
        ciphertext: Vec<u8>,
    },
}

impl EngineMessage {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            Self::SessionRequest { sender, eph_pub, signature, mldsa_signature, opk_id, kem_ct, header, ciphertext } => {
                // 0x01 classique ; 0x03 avec ciphertext ML-KEM (PQXDH) ;
                // 0x05 avec signature ML-DSA (hybride) ; 0x04 avec les deux.
                let mut out = vec![match (kem_ct.is_some(), mldsa_signature.is_some()) {
                    (true, true) => 0x04,
                    (true, false) => 0x03,
                    (false, true) => 0x05,
                    (false, false) => 0x01,
                }];
                out.extend_from_slice(sender);
                out.extend_from_slice(eph_pub);
                out.extend_from_slice(signature);
                // La signature ML-DSA de l'éphémère suit la signature
                // Ed25519, avant l'identifiant d'OPK (trames 0x04/0x05).
                if let Some(sig) = mldsa_signature {
                    out.extend_from_slice(sig);
                }
                out.extend_from_slice(&opk_id.to_be_bytes());
                out.extend_from_slice(&header.encode());
                if let Some(ct) = kem_ct {
                    out.extend_from_slice(ct);
                }
                out.extend_from_slice(ciphertext);
                out
            }
            Self::Data { sender, header, ciphertext } => {
                let mut out = vec![0x02];
                out.extend_from_slice(sender);
                out.extend_from_slice(&header.encode());
                out.extend_from_slice(ciphertext);
                out
            }
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, EngineError> {
        match bytes.first().copied() {
            Some(id @ (0x01 | 0x03 | 0x04 | 0x05)) => {
                // Trame commune : signature ML-DSA optionnelle (0x04/0x05,
                // feature "pqsig") insérée après la signature Ed25519,
                // en-tête de ratchet à longueur variable (fanions KEM),
                // puis ciphertext ML-KEM-768 de la SPK (0x03/0x04, X3DH
                // hybride PQXDH) et payload chiffré.
                let mldsa_opt =
                if id == 0x04 || id == 0x05 { Some(prekeys::MLDSA_SIG_BYTES) } else { None };
                if cfg!(not(feature = "pqsig")) && mldsa_opt.is_some() {
                    return Err(EngineError::PqSigUnsupported);
                }
                let mldsa_len = mldsa_opt.unwrap_or(0);
                // L'identifiant d'OPK suit immédiatement la (les) signature(s),
                // l'en-tête de ratchet vient ensuite (d'où bytes[177] sans
                // signature ML-DSA : 129 + 8 + 40).
                let opk_start = 129 + mldsa_len;
                let header_start = opk_start + 8;
                if bytes.len() < header_start + 41 {
                    return Err(EngineError::Malformed);
                }
                let header_len = Header::encoded_len(bytes[header_start + 40]);
                let kem_len =
                if id == 0x03 || id == 0x04 { Some(prekeys::KEM_CT_BYTES) } else { None };
                let fixed = header_start + header_len + kem_len.unwrap_or(0);
                if bytes.len() < fixed {
                    return Err(EngineError::Malformed);
                }
                let mut sender = [0u8; 32];
                sender.copy_from_slice(&bytes[1..33]);
                let mut eph_pub = [0u8; 32];
                eph_pub.copy_from_slice(&bytes[33..65]);
                let mut signature = [0u8; 64];
                signature.copy_from_slice(&bytes[65..129]);
                let mldsa_signature = match mldsa_opt {
                    Some(n) => {
                        let mut sig = [0u8; prekeys::MLDSA_SIG_BYTES];
                        sig.copy_from_slice(&bytes[129..129 + n]);
                        Some(sig)
                    }
                    None => None,
                };
                let opk_id =
                    u64::from_be_bytes(bytes[opk_start..header_start].try_into().expect("8 octets"));
                let header = Header::decode(&bytes[header_start..header_start + header_len])
                    .ok_or(EngineError::Malformed)?;
                let (kem_ct, ciphertext) = match kem_len {
                    Some(n) => {
                        let mut ct = [0u8; prekeys::KEM_CT_BYTES];
                        ct.copy_from_slice(
                            &bytes[header_start + header_len..header_start + header_len + n],
                        );
                        (Some(ct), &bytes[header_start + header_len + n..])
                    }
                    None => (None, &bytes[header_start + header_len..]),
                };
                Ok(Self::SessionRequest {
                    sender,
                    eph_pub,
                    signature,
                    mldsa_signature,
                    opk_id,
                    kem_ct,
                    header,
                    ciphertext: ciphertext.to_vec(),
                })
            }
            Some(0x02) => {
                // Data : en-tête à longueur variable après l'expéditeur.
                if bytes.len() < 74 {
                    return Err(EngineError::Malformed);
                }
                let header_len = Header::encoded_len(bytes[73]);
                if bytes.len() < 33 + header_len {
                    return Err(EngineError::Malformed);
                }
                let mut sender = [0u8; 32];
                sender.copy_from_slice(&bytes[1..33]);
                let header = Header::decode(&bytes[33..33 + header_len])
                    .ok_or(EngineError::Malformed)?;
                Ok(Self::Data { sender, header, ciphertext: bytes[33 + header_len..].to_vec() })
            }
            _ => Err(EngineError::Malformed),
        }
    }
}

/// Machine à états du client Dring.
pub struct DringEngine {
    identity: keys::IdentityKeyPair,
    dh_static: keys::DhKeyPair,
    /// Signed PreKey : signée par l'identité, clé de ratchet initiale du
    /// répondeur (spéc Signal). Rotation périodique à prévoir (TODO).
    signed_prekey: keys::DhKeyPair,
    signed_prekey_signature: [u8; 64],
    /// KEM ML-KEM-768 associé à la SPK (X3DH hybride PQXDH, feature
    /// "pq") : clé privée en mémoire, clé publique signée dans le bundle.
    #[cfg(feature = "pq")]
    kem_spk: pqx::KemSpk,
    /// Clé de signature ML-DSA-65 dérivée du secret d'identité
    /// (signatures hybrides, feature "pqsig").
    #[cfg(feature = "pqsig")]
    mldsa: pqsig::MldsaKeyPair,
    /// One-Time PreKeys : consommées à la première session, rechargées en
    /// lot quand le stock tombe à zéro.
    one_time: HashMap<u64, keys::DhKeyPair>,
    next_prekey_id: u64,
    contacts: HashMap<[u8; 32], Contact>,
    sessions: HashMap<[u8; 32], Session>,
    /// Groupes connus (fan-out pairwise, v0).
    groups: HashMap<[u8; 32], Group>,
    /// Déduplication des messages de groupe : (groupe, expéditeur, seq).
    group_seen: HashSet<([u8; 32], [u8; 32], u64)>,
    /// Groupes MLS (engine/mls.rs) : état en mémoire volatile.
    mls_groups: HashMap<[u8; 32], mls_group::MlsGroup>,
    /// Dédup des messages MLS : (groupe, expéditeur, seq).
    mls_seen: HashSet<([u8; 32], [u8; 32], u64)>,
    /// Fichiers en cours de réception (chunks E2EE à réassembler).
    incoming_files: HashMap<([u8; 32], [u8; 8]), files::IncomingFile>,
    /// Fichiers complets à consommer par le client (prise unique).
    completed_files: Vec<files::CompletedFile>,
    outbox: Outbox,
    mailbox: Mailbox,
    next_id: u64,
}

impl Default for DringEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DringEngine {
    pub fn new() -> Self {
        Self::from_parts(keys::IdentityKeyPair::generate(), keys::DhKeyPair::generate())
    }

    /// Reconstruit un moteur depuis des clés persistées (client web :
    /// IndexedDB ; natif : coffre/SQLCipher). Les clés privées ne quittent
    /// jamais l'appareil : elles sont exportées uniquement vers le stockage
    /// local du client.
    pub fn from_keys(identity_secret: [u8; 32], dh_secret: [u8; 32]) -> Self {
        Self::from_parts(
            keys::IdentityKeyPair::from_secret(identity_secret),
            keys::DhKeyPair::from_secret(dh_secret),
        )
    }

    /// Clé privée d'identité Ed25519 : à persister côté client uniquement.
    pub fn identity_secret_bytes(&self) -> [u8; 32] {
        self.identity.secret_bytes()
    }

    /// Clé privée X25519 statique : à persister côté client uniquement.
    pub fn dh_secret_bytes(&self) -> [u8; 32] {
        self.dh_static.secret_bytes()
    }

    fn from_parts(identity: keys::IdentityKeyPair, dh_static: keys::DhKeyPair) -> Self {
        // Graine d'identifiants dérivée de l'identité : évite les collisions
        // entre moteurs en test. TODO production : UUID v4 aléatoires.
        let pub_bytes = identity.public_bytes();
        let next_id = u64::from_be_bytes(pub_bytes[..8].try_into().expect("8 bytes"));
        let next_prekey_id =
            u64::from_be_bytes(pub_bytes[8..16].try_into().expect("8 bytes")) | 1;
        // Signed PreKey signée par l'identité (spéc Signal, section 3). En
        // PQXDH (feature "pq"), la signature couvre aussi la clé KEM.
        let signed_prekey = keys::DhKeyPair::generate();
        #[cfg(feature = "pq")]
        let kem_spk = pqx::generate();
        #[cfg(feature = "pq")]
        let spk_material = {
            let mut material = signed_prekey.public_bytes().to_vec();
            material.extend_from_slice(&kem_spk.ek);
            material
        };
        #[cfg(not(feature = "pq"))]
        let spk_material = signed_prekey.public_bytes().to_vec();
        let signed_prekey_signature = identity.sign(&spk_material).to_bytes();
        // Clé ML-DSA dérivée du secret d'identité : stable d'un lancement
        // à l'autre, sans RNG ni persistance (feature "pqsig").
        #[cfg(feature = "pqsig")]
        let mldsa = pqsig::MldsaKeyPair::from_identity_secret(&identity.secret_bytes());
        // Lot initial de One-Time PreKeys.
        let mut one_time = HashMap::new();
        for offset in 0..prekeys::ONE_TIME_PREKEY_BATCH as u64 {
            one_time.insert(next_prekey_id + offset, keys::DhKeyPair::generate());
        }
        Self {
            identity,
            dh_static,
            signed_prekey,
            signed_prekey_signature,
            #[cfg(feature = "pq")]
            kem_spk,
            #[cfg(feature = "pqsig")]
            mldsa,
            one_time,
            next_prekey_id: next_prekey_id + prekeys::ONE_TIME_PREKEY_BATCH as u64,
            contacts: HashMap::new(),
            sessions: HashMap::new(),
            groups: HashMap::new(),
            group_seen: HashSet::new(),
            mls_groups: HashMap::new(),
            mls_seen: HashSet::new(),
            incoming_files: HashMap::new(),
            completed_files: Vec::new(),
            outbox: Outbox::default(),
            mailbox: Mailbox::new(),
            next_id,
        }
    }

    /// Recharge un lot de One-Time PreKeys (stock épuisé).
    fn refill_one_time(&mut self) {
        for offset in 0..prekeys::ONE_TIME_PREKEY_BATCH as u64 {
            self.one_time
                .insert(self.next_prekey_id + offset, keys::DhKeyPair::generate());
        }
        self.next_prekey_id += prekeys::ONE_TIME_PREKEY_BATCH as u64;
    }

    /// Identité locale (clé publique Ed25519).
    pub fn identity(&self) -> [u8; 32] {
        self.identity.public_bytes()
    }

    /// Bundle public à diffuser (QR code, lien d'invitation). La One-Time
    /// PreKey annoncée est la plus ancienne non consommée ; le lot est
    /// rechargé quand il s'épuise.
    pub fn bundle(&self) -> IdentityBundle {
        let dh_static = self.dh_static.public_bytes();
        let signature = self.identity.sign(&dh_static).to_bytes();
        let signed_prekey = self.signed_prekey.public_bytes();
        // Sans la feature pq, le champ kem_spk du bundle n'existe pas :
        // aucune liaison à produire (évite une Option non typée, E0282).
        #[cfg(feature = "pq")]
        let kem_spk = Some(self.kem_spk.ek);
        // Signatures hybrides (feature "pqsig") : la clé ML-DSA signe la
        // clé statique et le même matériau SPK (KEM incluse) qu'Ed25519.
        #[cfg(feature = "pqsig")]
        let mldsa_pk = Some(self.mldsa.public_bytes());
        #[cfg(feature = "pqsig")]
        let mldsa_signature = Some(self.mldsa.sign(&dh_static));
        #[cfg(feature = "pqsig")]
        let mldsa_spk_signature = {
            let mut material = signed_prekey.to_vec();
            #[cfg(feature = "pq")]
            material.extend_from_slice(&self.kem_spk.ek);
            Some(self.mldsa.sign(&material))
        };
        if self.one_time.is_empty() {
            // Lot épuisé : bundle sans OPK (X3DH reste défini, DH1-DH3).
            return IdentityBundle {
                identity: self.identity.public_bytes(),
                dh_static,
                signature,
                signed_prekey,
                signed_prekey_signature: self.signed_prekey_signature,
                #[cfg(feature = "pq")]
                kem_spk,
                #[cfg(feature = "pqsig")]
                mldsa_pk,
                #[cfg(feature = "pqsig")]
                mldsa_signature,
                #[cfg(feature = "pqsig")]
                mldsa_spk_signature,
                one_time_prekey: None,
            };
        }
        let (&id, pair) = self.one_time.iter().min_by_key(|(&id, _)| id).expect("non vide");
        IdentityBundle {
            identity: self.identity.public_bytes(),
            dh_static,
            signature,
            signed_prekey,
            signed_prekey_signature: self.signed_prekey_signature,
            #[cfg(feature = "pq")]
            kem_spk,
            #[cfg(feature = "pqsig")]
            mldsa_pk,
            #[cfg(feature = "pqsig")]
            mldsa_signature,
            #[cfg(feature = "pqsig")]
            mldsa_spk_signature,
            one_time_prekey: Some((pair.public_bytes(), id)),
        }
    }

    /// Enregistre un contact après vérification de son bundle signé
    /// (signature de la clé statique ET du Signed PreKey).
    pub fn add_contact(&mut self, bundle: IdentityBundle) -> Result<Contact, EngineError> {
        let signature = ed25519_dalek::Signature::from_bytes(&bundle.signature);
        if !keys::IdentityKeyPair::verify(&bundle.identity, &bundle.dh_static, &signature) {
            return Err(EngineError::Authentication);
        }
        let spk_signature =
            ed25519_dalek::Signature::from_bytes(&bundle.signed_prekey_signature);
        // La signature de la SPK couvre aussi la clé KEM (PQXDH) : les
        // deux sont authentifiées ensemble par l'identité du pair.
        #[allow(unused_mut)] // mut utile seulement sous la feature pq
        let mut spk_material = bundle.signed_prekey.to_vec();
        #[cfg(feature = "pq")]
        if let Some(kem) = bundle.kem_spk {
            spk_material.extend_from_slice(&kem);
        }
        if !keys::IdentityKeyPair::verify(&bundle.identity, &spk_material, &spk_signature) {
            return Err(EngineError::Authentication);
        }
        // Règle « deux signatures exigées » : dès que le bundle annonce une
        // clé ML-DSA, les deux signatures ML-DSA doivent être valides (pas
        // de repli silencieux vers Ed25519 seul).
        #[cfg(feature = "pqsig")]
        if let Some(pk) = bundle.mldsa_pk {
            let Some(static_sig) = bundle.mldsa_signature else {
                return Err(EngineError::Authentication);
            };
            let Some(spk_sig) = bundle.mldsa_spk_signature else {
                return Err(EngineError::Authentication);
            };
            if !pqsig::verify(&pk, &bundle.dh_static, &static_sig)
                || !pqsig::verify(&pk, &spk_material, &spk_sig)
            {
                return Err(EngineError::Authentication);
            }
        }
        let contact = Contact {
            identity: bundle.identity,
            dh_static: bundle.dh_static,
            signed_prekey: bundle.signed_prekey,
            #[cfg(feature = "pq")]
            kem_spk: bundle.kem_spk,
            #[cfg(feature = "pqsig")]
            mldsa_pk: bundle.mldsa_pk,
            one_time_prekey: bundle.one_time_prekey,
        };
        self.contacts.insert(bundle.identity, contact);
        Ok(contact)
    }

    /// Crée un groupe local : identifiant aléatoire, membres triés et
    /// dédupliqués (le créateur y est toujours inclus). Les membres doivent
    /// être des contacts établis pour recevoir les messages.
    pub fn create_group(&mut self, name: &str, members: &[[u8; 32]]) -> Result<[u8; 32], EngineError> {
        if name.is_empty() || name.len() > u16::MAX as usize || members.len() + 1 > groups::MAX_MEMBERS {
            return Err(EngineError::Malformed);
        }
        let mut list = members.to_vec();
        list.push(self.identity());
        list.sort_unstable();
        list.dedup();
        let id = keys::DhKeyPair::generate().public_bytes();
        self.groups.insert(
            id,
            Group { id, name: name.to_string(), members: list, next_seq: 0 },
        );
        Ok(id)
    }

    /// Réenregistre un groupe connu (restauration client : l'état groupes
    /// du moteur est en mémoire volatile). La vue des membres sera remise à
    /// jour par les prochains messages reçus.
    pub fn restore_group(&mut self, id: [u8; 32], name: String, members: Vec<[u8; 32]>) {
        self.groups
            .insert(id, Group { id, name, members, next_seq: 0 });
    }

    /// Chiffre un message de groupe pour chaque membre (fan-out pairwise) :
    /// une enveloppe par membre, SessionRequest (X3DH) ou Data (ratchet)
    /// selon l'état de la session.
    pub fn send_group(&mut self, group_id: &[u8; 32], text: &[u8], now: u64) -> Result<Vec<Envelope>, EngineError> {
        let (members, name, seq) = {
            let group = self.groups.get(group_id).ok_or(EngineError::UnknownGroup)?;
            (group.members.clone(), group.name.clone(), group.next_seq)
        };
        let me = self.identity();
        let payload = groups::encode(&groups::GroupMessage {
            group_id: *group_id,
            seq,
            sender: me,
            members: members.clone(),
            name,
            text: text.to_vec(),
        });
        let mut envelopes = Vec::new();
        for member in &members {
            if *member == me {
                continue;
            }
            envelopes.push(self.encrypt_to(member, &payload, now)?);
        }
        if let Some(group) = self.groups.get_mut(group_id) {
            group.next_seq += 1;
        }
        Ok(envelopes)
    }

    /// Chiffre, met en file et renvoie l'enveloppe à transmettre.
    pub fn send(&mut self, to: &[u8; 32], plaintext: &[u8], now: u64) -> Result<Envelope, EngineError> {
        self.encrypt_to(to, plaintext, now)
    }

    /// Chiffrement pairwise partagé par send et send_group : la charge
    /// est paddée avant chiffrement (la longueur au transport ne révèle
    /// que la classe de taille, cf. crypto::padding).
    fn encrypt_to(&mut self, to: &[u8; 32], plaintext: &[u8], now: u64) -> Result<Envelope, EngineError> {
        self.encrypt_to_raw(to, &crate::crypto::padding::pad(plaintext), now)
    }

    /// Chiffrement brut, sans padding : réservé aux chunks de fichiers,
    /// où gonfler chaque chunk de 48 Kio coûterait ~33 % de bande
    /// passante sur BLE/LoRa (la taille d'un fichier est de toute façon
    /// bornée par MAX_FILE_BYTES, et le nombre de chunks révèle déjà sa
    /// classe de taille).
    fn encrypt_to_raw(&mut self, to: &[u8; 32], plaintext: &[u8], now: u64) -> Result<Envelope, EngineError> {
        let payload = if let Some(session) = self.sessions.get_mut(to) {
            let (header, ciphertext) = session.encrypt(plaintext, &[]).map_err(|_| EngineError::Crypto)?;
            EngineMessage::Data { sender: self.identity(), header, ciphertext }.serialize()
        } else {
            let contact = *self.contacts.get(to).ok_or(EngineError::UnknownContact)?;
            // X3DH complet (spéc Signal) : DH1..DH4, OPK optionnelle.
            let eph = keys::DhKeyPair::generate();
            let (opk, opk_id) = match contact.one_time_prekey {
                Some((pub_key, id)) => (Some(pub_key), id),
                None => (None, prekeys::NO_ONE_TIME_PREKEY),
            };
            // X3DH hybride (PQXDH) : encapsulation ML-KEM contre la clé
            // KEM de la SPK du contact, secret mélangé aux DH dans le
            // HKDF. Repli : bundle sans clé KEM -> X3DH classique (0x01).
            #[cfg(feature = "pq")]
            let (kem_ct, x3dh_ss, sk) = match contact.kem_spk {
                Some(kem_ek) => {
                    let (ct, ss) =
                        pqx::encapsulate(&kem_ek).map_err(|_| EngineError::Crypto)?;
                    (
                        Some(ct),
                        Some(ss),
                        prekeys::shared_secret_pq(
                            &self.dh_static,
                            &eph,
                            &contact.dh_static,
                            &contact.signed_prekey,
                            opk.as_ref(),
                            &ss,
                        ),
                    )
                }
                None => (
                    None,
                    None,
                    prekeys::shared_secret(
                        &self.dh_static,
                        &eph,
                        &contact.dh_static,
                        &contact.signed_prekey,
                        opk.as_ref(),
                    ),
                ),
            };
            #[cfg(not(feature = "pq"))]
            let (kem_ct, x3dh_ss, sk) = (
                None,
                None::<[u8; 32]>,
                prekeys::shared_secret(
                    &self.dh_static,
                    &eph,
                    &contact.dh_static,
                    &contact.signed_prekey,
                    opk.as_ref(),
                ),
            );
            // Ratchet hybride (pq) : la clé KEM du bundle du pair et le
            // secret ML-KEM de la SessionRequest nourrissent les chaînes.
            #[cfg(feature = "pq")]
            let mut session = Session::init_alice(
                &sk,
                contact.signed_prekey,
                contact.kem_spk.as_ref(),
                x3dh_ss.as_ref(),
            );
            #[cfg(not(feature = "pq"))]
            let mut session = Session::init_alice(&sk, contact.signed_prekey, None, None);
            let (header, ciphertext) = session.encrypt(plaintext, &[]).map_err(|_| EngineError::Crypto)?;
            // OPK à usage unique : la copie locale est retirée pour ne jamais
            // la réutiliser. Une session perdue repartira sans OPK, X3DH
            // restant défini (DH1-DH3) ; le client rafraîtchira le bundle.
            if opk_id != prekeys::NO_ONE_TIME_PREKEY {
                self.contacts
                    .entry(*to)
                    .and_modify(|c| c.one_time_prekey = None);
            }
            self.sessions.insert(*to, session);
            EngineMessage::SessionRequest {
                sender: self.identity(),
                eph_pub: eph.public_bytes(),
                signature: self.identity.sign(&eph.public_bytes()).to_bytes(),
                // Signature hybride de l'éphémère : toujours produite quand
                // le moteur possède une clé ML-DSA. Le destinataire l'exige
                // via le mldsa_pk annoncé dans NOTRE bundle (« deux
                // signatures exigées », pas de repli vers Ed25519 seul).
                #[cfg(feature = "pqsig")]
                mldsa_signature: Some(self.mldsa.sign(&eph.public_bytes())),
                #[cfg(not(feature = "pqsig"))]
                mldsa_signature: None,
                opk_id,
                kem_ct,
                header,
                ciphertext,
            }
            .serialize()
        };

        self.next_id = self.next_id.wrapping_add(1);
        // Horodatage sur le câble arrondi à la minute : le relais ne
        // voit pas la seconde d'émission. Le TTL court à partir de
        // l'horodatage arrondi (7 jours, marge de 59 s sans objet).
        let created = horodatage_arrondi(now);
        let envelope = Envelope {
            id: self.next_id,
            recipient: *to,
            sender: self.identity(),
            ciphertext: payload,
            created_at: created,
            expires_at: created + MESSAGE_TTL_SECS,
        };
        self.outbox.push(envelope.clone(), now);
        Ok(envelope)
    }

    /// Traite une enveloppe reçue : établit la session si besoin, déchiffre
    /// et range le message dans la boîte de réception locale.
    pub fn receive(&mut self, envelope: &Envelope, now: u64) -> Result<(), EngineError> {
        if envelope.recipient != self.identity() {
            return Err(EngineError::NotForMe);
        }
        if envelope.expired(now) {
            return Err(EngineError::Expired);
        }
        let message = EngineMessage::parse(&envelope.ciphertext)?;
        let (sender, plaintext) = match message {
            EngineMessage::SessionRequest { sender, eph_pub, signature, mldsa_signature, opk_id, kem_ct, header, ciphertext } => {
                let signature = ed25519_dalek::Signature::from_bytes(&signature);
                if !keys::IdentityKeyPair::verify(&sender, &eph_pub, &signature) {
                    return Err(EngineError::Authentication);
                }
                // L'expéditeur doit être un contact connu (pas d'inconnus par défaut).
                let contact = *self.contacts.get(&sender).ok_or(EngineError::UnknownContact)?;
                // Règle « deux signatures exigées » : si le contact annonce
                // une clé ML-DSA, la trame doit porter la seconde signature
                // de l'éphémère, valide (pas de repli silencieux).
                #[cfg(feature = "pqsig")]
                match (contact.mldsa_pk, mldsa_signature) {
                    (None, None) => {}
                    (Some(pk), Some(sig)) => {
                        if !pqsig::verify(&pk, &eph_pub, &sig) {
                            return Err(EngineError::Authentication);
                        }
                    }
                    // Clé annoncée sans signature, ou signature sans clé.
                    _ => return Err(EngineError::Authentication),
                }
                #[cfg(not(feature = "pqsig"))]
                if mldsa_signature.is_some() {
                    return Err(EngineError::PqSigUnsupported);
                }
                // OPK consommée une seule fois ; 0 = X3DH sans OPK.
                let opk = if opk_id == prekeys::NO_ONE_TIME_PREKEY {
                    None
                } else {
                    let pair = self.one_time.remove(&opk_id).ok_or(EngineError::Prekey)?;
                    if self.one_time.is_empty() {
                        // Lot épuisé : rechargement immédiat (les nouvelles
                        // OPK seront annoncées au prochain bundle).
                        self.refill_one_time();
                    }
                    Some(pair)
                };
                // X3DH hybride (PQXDH) : décapsulation ML-KEM puis mélange
                // du secret KEM aux DH (et à la première chaîne du ratchet).
                // Sans feature pq : refus propre.
                #[cfg(feature = "pq")]
                let (sk, pending_kem_ss) = match kem_ct {
                    Some(ct) => {
                        let ss = pqx::decapsulate(&self.kem_spk.dk, &ct);
                        (
                            prekeys::respond_pq(
                                &self.dh_static,
                                &self.signed_prekey,
                                &contact.dh_static,
                                &eph_pub,
                                opk.as_ref(),
                                &ss,
                            ),
                            Some(ss),
                        )
                    }
                    None => (
                        prekeys::respond(
                            &self.dh_static,
                            &self.signed_prekey,
                            &contact.dh_static,
                            &eph_pub,
                            opk.as_ref(),
                        ),
                        None,
                    ),
                };
                #[cfg(not(feature = "pq"))]
                let (sk, pending_kem_ss) = {
                    if kem_ct.is_some() {
                        return Err(EngineError::PqUnsupported);
                    }
                    (
                        prekeys::respond(
                            &self.dh_static,
                            &self.signed_prekey,
                            &contact.dh_static,
                            &eph_pub,
                            opk.as_ref(),
                        ),
                        None,
                    )
                };
                // Ratchet hybride (pq) : la paire KEM de la SPK devient la
                // clé KEM de la première clé de ratchet du répondeur.
                #[cfg(feature = "pq")]
                let dk_bytes = self.kem_spk.dk_bytes();
                #[cfg(feature = "pq")]
                let my_kem = Some((&dk_bytes, &self.kem_spk.ek));
                #[cfg(not(feature = "pq"))]
                let my_kem:
                    Option<(&[u8; prekeys::KEM_DK_BYTES], &[u8; prekeys::KEM_PK_BYTES])> = None;
                let mut session = Session::init_bob(
                    &sk,
                    self.signed_prekey.clone(),
                    pending_kem_ss.as_ref(),
                    my_kem,
                );
                let plaintext = session.decrypt(&header, &ciphertext, &[]).map_err(|_| EngineError::Crypto)?;
                // Retire le bourrage de l'expéditeur (tolérant : une
                // charge non paddée repasse telle quelle).
                self.sessions.insert(sender, session);
                (sender, crate::crypto::padding::unpad(&plaintext))
            }
            EngineMessage::Data { sender, header, ciphertext } => {
                let session = self.sessions.get_mut(&sender).ok_or(EngineError::NoSession)?;
                let plaintext = session.decrypt(&header, &ciphertext, &[]).map_err(|_| EngineError::Crypto)?;
                // Retire le bourrage de l'expéditeur (tolérant : une
                // charge non paddée repasse telle quelle).
                (sender, crate::crypto::padding::unpad(&plaintext))
            }
        };
        // Payload de groupe (fan-out pairwise) : découverte ou mise à jour
        // de la vue du groupe et déduplication, puis stockage tel quel (le
        // client décode pour l'affichage). Le dernier expéditeur fait foi
        // sur la composition (v0).
        if plaintext.first() == Some(&GROUP_TAG) {
            let view = groups::decode(&plaintext)?;
            if !view.members.contains(&sender) {
                return Err(EngineError::Authentication);
            }
            let key = (view.group_id, sender, view.seq);
            if self.group_seen.contains(&key) {
                return Err(EngineError::Duplicate);
            }
            self.group_seen.insert(key);
            let group = self.groups.entry(view.group_id).or_insert_with(|| Group {
                id: view.group_id,
                name: view.name.clone(),
                members: Vec::new(),
                next_seq: 0,
            });
            group.name = view.name;
            group.members = view.members;
        }

        // Fichier en chunks (E2EE pairwise) : réassemblage dédié, sans
        // passage dans la boîte de réception de texte.
        if plaintext.first() == Some(&files::ATTACHMENT_TAG) {
            self.handle_file_chunk(sender, &plaintext, now)?;
            return Ok(());
        }
        // Groupes MLS (engine/mls.rs) : trames 0x21 (commit), 0x22 (welcome)
        // et 0x23 (message) traitées par le sous-module. Un commit ou un
        // welcome ne passe PAS en boîte ; un 0x23 y arrive déchiffré.
        if matches!(
            plaintext.first(),
            Some(&mls_group::COMMIT_TAG) | Some(&mls_group::WELCOME_TAG) | Some(&mls_group::APP_TAG)
        ) {
            self.handle_mls_frame(&plaintext, envelope.id, envelope.created_at, now)?;
            return Ok(());
        }
        // En local, le champ ciphertext porte le message déchiffré :
        // la protection au repos est assurée par SQLCipher (stockage chiffré).
        let local = Envelope {
            id: envelope.id,
            recipient: self.identity(),
            sender,
            ciphertext: plaintext,
            created_at: envelope.created_at,
            expires_at: now + MESSAGE_TTL_SECS,
        };
        self.mailbox
            .insert(local, now)
            .map_err(|_| EngineError::Malformed)?;
        Ok(())
    }

    // -------------------------------------------------------------------
    // Fichiers et notes vocales : chunks E2EE pairwise (cf. files.rs).
    // -------------------------------------------------------------------

    /// Envoie un fichier en chunks chiffrés (session Double Ratchet
    /// existante, X3DH à la première session). Chaque chunk part comme
    /// une enveloppe opaque de plus ; l'ordre d'arrivée est sans
    /// importance pour le réassemblage (métadonnées répétées sur chaque
    /// chunk). Renvoie l'identifiant de transfert et le nombre de chunks.
    pub fn send_file(&mut self, to: &[u8; 32], mime: &str, name: &str, bytes: &[u8], now: u64) -> Result<files::SentFile, EngineError> {
        if bytes.len() > files::MAX_FILE_BYTES {
            return Err(EngineError::FileTooLarge { max: files::MAX_FILE_BYTES });
        }
        if mime.len() > files::META_MAX || name.is_empty() || name.len() > files::META_MAX {
            return Err(EngineError::Malformed);
        }
        let transfer_id = self.random_transfer_id();
        let total = files::chunk_count(bytes.len()) as u16;
        for (seq, data) in files::split_chunks(bytes).into_iter().enumerate() {
            let payload = files::encode_chunk(&files::ChunkMeta {
                transfer_id,
                total,
                seq: seq as u16,
                mime: mime.to_string(),
                name: name.to_string(),
                data,
            });
            self.encrypt_to_raw(to, &payload, now)?;
        }
        Ok(files::SentFile { transfer_id, chunks: total as usize })
    }

    /// Note vocale : audio ogg/opus, durée normalisée dans le nom ; le
    /// rendu (lecteur audio) reste un choix du client.
    pub fn send_voice_note(&mut self, to: &[u8; 32], audio: &[u8], duration_ms: u32, now: u64) -> Result<files::SentFile, EngineError> {
        let name = format!("note-vocale-{}ms-{}.ogg", duration_ms, now);
        self.send_file(to, "audio/ogg", &name, audio, now)
    }

    /// Progression des fichiers en cours de réception.
    pub fn incoming_files(&self) -> Vec<files::FileProgress> {
        let mut out: Vec<files::FileProgress> = self
            .incoming_files
            .iter()
            .map(|((sender, _), file)| files::FileProgress {
                transfer_id: file.transfer_id,
                sender: *sender,
                mime: file.mime.clone(),
                name: file.name.clone(),
                received: file.chunks.len(),
                total: file.total,
            })
            .collect();
        out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Fichiers complets reçus, prêts à afficher (prise unique : l'appel
    /// les retire du moteur ; le client les persiste s'il le souhaite).
    pub fn take_completed_files(&mut self) -> Vec<files::CompletedFile> {
        std::mem::take(&mut self.completed_files)
    }

    /// Réception d'un chunk de fichier en clair (post-ratchet) : dédup
    /// (transfert, seq) idempotent, stockage et réassemblage à complétion.
    fn handle_file_chunk(&mut self, sender: [u8; 32], payload: &[u8], now: u64) -> Result<(), EngineError> {
        let chunk = files::decode_chunk(payload)?;
        let key = (sender, chunk.transfer_id);
        if !self.incoming_files.contains_key(&key) {
            if self.incoming_files.len() >= files::MAX_INCOMING {
                return Err(EngineError::AttachmentOverflow);
            }
            self.incoming_files.insert(
                key,
                files::IncomingFile {
                    transfer_id: chunk.transfer_id,
                    mime: chunk.mime.clone(),
                    name: chunk.name.clone(),
                    total: chunk.total,
                    chunks: std::collections::BTreeMap::new(),
                    updated_at: now,
                },
            );
        }
        {
            let entry = self.incoming_files.get_mut(&key).expect("entrée insérée");
            if entry.chunks.contains_key(&chunk.seq) {
                return Ok(()); // retransmission : ignorée (idempotent)
            }
            entry.chunks.insert(chunk.seq, chunk.data);
            entry.updated_at = now;
        }
        let complete = self
            .incoming_files
            .get(&key)
            .map(|file| file.is_complete())
            .unwrap_or(false);
        if complete {
            let file = self.incoming_files.remove(&key).expect("entrée présente");
            let data = file.assemble();
            self.completed_files.push(files::CompletedFile {
                transfer_id: file.transfer_id,
                sender,
                mime: file.mime,
                name: file.name,
                data,
                received_at: now,
            });
        }
        Ok(())
    }

    /// Identifiant de transfert aléatoire (8 octets).
    fn random_transfer_id(&self) -> [u8; 8] {
        use rand_core::RngCore;
        let mut id = [0u8; 8];
        rand_core::OsRng.fill_bytes(&mut id);
        id
    }

    /// Groupes connus, triés par nom : (id, nom, membres).
    pub fn groups(&self) -> Vec<groups::GroupSummary<'_>> {
        let mut out: Vec<_> = self
            .groups
            .values()
            .map(|g| (g.id, g.name.as_str(), g.members.clone()))
            .collect();
        out.sort_unstable_by(|a, b| a.1.cmp(b.1));
        out
    }

    /// Décode un payload de groupe depuis le champ ciphertext local d'une
    /// enveloppe reçue (les messages texte simples sont de l'UTF-8 : aucun
    /// ne commence par le marqueur de groupe).
    pub fn decode_group_message(payload: &[u8]) -> Result<groups::GroupMessage, EngineError> {
        groups::decode(payload)
    }

    /// Transmissions dûes (à remettre au transport sélectionné).
    pub fn transmissions_due(&mut self, now: u64) -> Vec<Envelope> {
        self.outbox.due(now)
    }

    pub fn mark_sent(&mut self, id: u64) -> bool {
        self.outbox.mark_sent(id)
    }

    pub fn mark_failed(&mut self, id: u64, now: u64) {
        let _ = self.outbox.mark_failed(id, now);
    }

    /// Messages déchiffrés en attente de lecture.
    pub fn pending_messages(&self, now: u64) -> Vec<Envelope> {
        self.mailbox.pending(now)
    }

    /// Accusé de lecture applicatif.
    pub fn acknowledge(&mut self, id: u64) -> bool {
        self.mailbox.acknowledge(id).is_some()
    }

    /// Nombre de sécurité avec un contact : empreinte symétrique des deux
    /// clés d'identité Ed25519 (6 groupes de 5 chiffres) à comparer hors
    /// bande (lecture croisée, QR) pour détecter une substitution de clé.
    pub fn safety_number(&self, contact: &[u8; 32]) -> Result<String, EngineError> {
        let known = self.contacts.get(contact).ok_or(EngineError::UnknownContact)?;
        Ok(safety::safety_number(&self.identity(), &known.identity))
    }

    /// Indique si une session chiffrée est établie avec ce pair.
    pub fn has_session(&self, peer: &[u8; 32]) -> bool {
        self.sessions.contains_key(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linked_pair() -> (DringEngine, DringEngine) {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).expect("valid bundle");
        bob.add_contact(alice.bundle()).expect("valid bundle");
        (alice, bob)
    }

    #[test]
    fn safety_number_et_presence_de_session() {
        let (mut alice, mut bob) = linked_pair();
        // 6 groupes de 5 chiffres, identique des deux côtés (ordre canonique).
        let n = alice.safety_number(&bob.identity()).expect("contact connu");
        let m = bob.safety_number(&alice.identity()).expect("contact connu");
        assert_eq!(n, m);
        assert_eq!(n.split(' ').count(), 6);
        assert!(n.chars().all(|c| c.is_ascii_digit() || c == ' '));
        // Aucune session tant qu'aucun message n'a circulé ; le premier
        // envoi (SessionRequest) établit la session localement.
        assert!(!alice.has_session(&bob.identity()));
        let envelope = alice.send(&bob.identity(), b"bonjour", 1000).expect("envoi");
        assert!(alice.has_session(&bob.identity()));
        bob.receive(&envelope, 1000).expect("reception");
        assert!(bob.has_session(&alice.identity()));
    }

    #[test]
    fn session_establishment_and_reply() {
        let (mut alice, mut bob) = linked_pair();

        // Premier message : SessionRequest signée, session établie des deux côtés.
        let envelope = alice.send(&bob.identity(), b"salut", 1000).unwrap();
        bob.receive(&envelope, 1000).unwrap();
        let messages = bob.pending_messages(1000);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].ciphertext, b"salut");
        assert!(bob.acknowledge(messages[0].id));

        // Réponse : message Data sur la session ratchetée.
        let reply = bob.send(&alice.identity(), b"salut !", 1001).unwrap();
        alice.receive(&reply, 1001).unwrap();
        assert_eq!(alice.pending_messages(1001)[0].ciphertext, b"salut !");
    }

    #[test]
    fn multiple_messages_and_dh_ratchet() {
        let (mut alice, mut bob) = linked_pair();
        for i in 0..3u64 {
            let envelope = alice.send(&bob.identity(), format!("msg{i}").as_bytes(), 1000 + i).unwrap();
            bob.receive(&envelope, 1000 + i).unwrap();
        }
        let messages = bob.pending_messages(1003);
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].ciphertext, b"msg0");

        // Réponse de Bob : ratchet DH (nouvelle clé publique dans l'en-tête).
        let reply = bob.send(&alice.identity(), b"ok", 1004).unwrap();
        alice.receive(&reply, 1004).unwrap();
        assert_eq!(alice.pending_messages(1004)[0].ciphertext, b"ok");

        // Alice continue d'émettre après le ratchet.
        let envelope = alice.send(&bob.identity(), b"apres", 1005).unwrap();
        bob.receive(&envelope, 1005).unwrap();
        assert_eq!(bob.pending_messages(1005).last().unwrap().ciphertext, b"apres");
    }

    #[test]
    fn x3dh_without_one_time_prekey() {
        // Contact ajouté avec un bundle sans OPK : X3DH reste défini (DH1-3).
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        let mut bob_bundle = bob.bundle();
        bob_bundle.one_time_prekey = None;
        alice.add_contact(bob_bundle).expect("bundle");
        bob.add_contact(alice.bundle()).expect("bundle");
        let envelope = alice.send(&bob.identity(), b"sans opk", 1000).unwrap();
        bob.receive(&envelope, 1000).unwrap();
        assert_eq!(bob.pending_messages(1000)[0].ciphertext, b"sans opk");
    }

    #[test]
    fn one_time_prekey_consumed_once() {
        let (mut alice, mut bob) = linked_pair();
        let _opk_id = bob.bundle().one_time_prekey.expect("opk annoncée").1;
        let envelope = alice.send(&bob.identity(), b"premier", 1000).unwrap();
        bob.receive(&envelope, 1000).unwrap();
        // L'OPK a été consommée : rejouer la même SessionRequest échoue.
        assert!(matches!(bob.receive(&envelope, 1001), Err(EngineError::Prekey)));
    }

    #[test]
    fn unknown_opk_id_rejected() {
        let (mut alice, mut bob) = linked_pair();
        let mut envelope = alice.send(&bob.identity(), b"test", 1000).unwrap();
        // Identifiant d'OPK falsifié (il suit les signatures : 129..137, ou
        // 129 + taille ML-DSA sous pqsig, trame 0x04) : hors lot
        // séquentiel -> prekey inconnue, ou OPK différente -> échec crypto.
        let tamper_offset =
            if cfg!(feature = "pqsig") { 129 + prekeys::MLDSA_SIG_BYTES + 1 } else { 130 };
        envelope.ciphertext[tamper_offset] ^= 0xFF;
        assert!(matches!(
            bob.receive(&envelope, 1000),
            Err(EngineError::Prekey) | Err(EngineError::Crypto)
        ));
    }

    #[test]
    fn rejects_forged_signed_prekey() {
        let mut alice = DringEngine::new();
        let bob = DringEngine::new();
        let mut bundle = bob.bundle();
        bundle.signed_prekey = [7u8; 32]; // SPK substituée, sans re-signature
        assert!(matches!(alice.add_contact(bundle), Err(EngineError::Authentication)));
    }

    #[test]
    fn rejects_forged_session_request() {
        let (mut alice, mut bob) = linked_pair();
        let mut envelope = alice.send(&bob.identity(), b"salut", 1000).unwrap();
        // Falsification de la signature (octets 65..129 du payload).
        envelope.ciphertext[70] ^= 0xFF;
        assert!(matches!(bob.receive(&envelope, 1000), Err(EngineError::Authentication)));
    }

    #[test]
    fn rejects_unknown_sender() {
        let mut alice = DringEngine::new();
        let mut eve = DringEngine::new();
        // Alice connaît Eve, mais Eve ne connaît pas Alice : le contact doit
        // être mutuel, la SessionRequest signée ne suffit pas à elle seule.
        alice.add_contact(eve.bundle()).expect("valid bundle");
        let envelope = alice.send(&eve.identity(), b"salut", 1000).unwrap();
        assert!(matches!(eve.receive(&envelope, 1000), Err(EngineError::UnknownContact)));
    }

    #[test]
    fn outbox_lifecycle_through_engine() {
        let (mut alice, mut _bob) = linked_pair();
        let _ = alice.send(&_bob.identity(), b"file", 1000).unwrap();
        let due = alice.transmissions_due(1000);
        assert_eq!(due.len(), 1);
        alice.mark_sent(due[0].id);
        assert!(alice.transmissions_due(1001).is_empty());
    }

    fn linked_trio() -> (DringEngine, DringEngine, DringEngine) {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        let mut carol = DringEngine::new();
        let bundles = [bob.bundle(), carol.bundle(), alice.bundle()];
        alice.add_contact(bundles[0]).unwrap();
        alice.add_contact(bundles[1]).unwrap();
        bob.add_contact(alice.bundle()).unwrap();
        bob.add_contact(bundles[1]).unwrap();
        carol.add_contact(bundles[2]).unwrap();
        carol.add_contact(bundles[0]).unwrap();
        (alice, bob, carol)
    }

    #[test]
    fn padding_masque_la_classe_de_taille() {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).expect("contact");
        bob.add_contact(alice.bundle()).expect("contact");
        // Premier message : établit la session (SessionRequest).
        let init = alice.send(&bob.identity(), b"bonjour", 1000).expect("envoi");
        bob.receive(&init, 1000).expect("reception");
        // Deux messages de tailles différentes, même palier : mêmes
        // longueurs de chiffré au transport.
        let petit = alice.send(&bob.identity(), b"a", 1001).expect("envoi");
        let moyen = alice.send(&bob.identity(), &[b'x'; 50], 1002).expect("envoi");
        assert_eq!(petit.ciphertext.len(), moyen.ciphertext.len());
        // Les contenus exacts sont restaurés côté destinataire.
        bob.receive(&petit, 1002).expect("reception");
        bob.receive(&moyen, 1002).expect("reception");
        let msgs = bob.pending_messages(1002);
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[1].ciphertext, b"a");
        assert_eq!(msgs[2].ciphertext, &[b'x'; 50][..]);
    }

    #[test]
    fn horodatage_arrondi_a_la_minute() {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).expect("contact");
        bob.add_contact(alice.bundle()).expect("contact");
        let env = alice.send(&bob.identity(), b"salut", 1234).expect("envoi");
        assert_eq!(env.created_at, 1200);
        assert_eq!(env.expires_at, 1200 + MESSAGE_TTL_SECS);
        // Une émission pile sur une minute reste sur la minute.
        let env2 = alice.send(&bob.identity(), b"encore", 1260).expect("envoi 2");
        assert_eq!(env2.created_at, 1260);
    }

    fn deliver(eng: &mut DringEngine, envelopes: &[Envelope], now: u64) {
        let me = eng.identity();
        for e in envelopes {
            if e.recipient == me {
                eng.receive(e, now).expect("réception");
            }
        }
    }

    #[test]
    fn group_fan_out_discovery_and_reply() {
        let (mut alice, mut bob, mut carol) = linked_trio();
        let gid = alice
            .create_group("équipe", &[bob.identity(), carol.identity()])
            .unwrap();
        let envelopes = alice.send_group(&gid, b"bonjour a tous", 1000).unwrap();
        assert_eq!(envelopes.len(), 2);
        deliver(&mut bob, &envelopes, 1000);
        deliver(&mut carol, &envelopes, 1000);

        // Le groupe est découvert à la réception, avec la vue de l'expéditeur.
        let groups = bob.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].1, "équipe");
        let mut expected = vec![alice.identity(), bob.identity(), carol.identity()];
        expected.sort_unstable();
        assert_eq!(groups[0].2, expected);

        let messages = bob.pending_messages(1000);
        let view = DringEngine::decode_group_message(&messages[0].ciphertext).unwrap();
        assert_eq!(view.sender, alice.identity());
        assert_eq!(view.text, b"bonjour a tous");

        // Réponse de Bob : Alice et Carol reçoivent, seq de l'émetteur à 0.
        // Bob rafraîchit d'abord le bundle de Carol : Alice a consommé la
        // première One-Time PreKey annoncée (usage unique).
        bob.add_contact(carol.bundle()).unwrap();
        let replies = bob.send_group(&gid, b"salut", 1001).unwrap();
        assert_eq!(replies.len(), 2);
        deliver(&mut alice, &replies, 1001);
        deliver(&mut carol, &replies, 1001);
        let seen = DringEngine::decode_group_message(
            &alice.pending_messages(1001)[0].ciphertext,
        )
        .unwrap();
        assert_eq!(seen.seq, 0);
        assert_eq!(seen.text, b"salut");

        // Deuxième message d'Alice : seq incrémentée.
        let second = alice.send_group(&gid, b"deuxieme", 1002).unwrap();
        deliver(&mut bob, &second, 1002);
        let view = DringEngine::decode_group_message(
            &bob.pending_messages(1002).last().unwrap().ciphertext,
        )
        .unwrap();
        assert_eq!(view.seq, 1);
    }

    #[test]
    fn group_send_requires_known_group() {
        let (mut alice, _bob, _carol) = linked_trio();
        assert!(matches!(
            alice.send_group(&[0u8; 32], b"x", 1000),
            Err(EngineError::UnknownGroup)
        ));
    }

    #[test]
    fn group_restore_after_engine_reload() {
        let (mut alice, mut bob, carol) = linked_trio();
        let gid = alice
            .create_group("équipe", &[bob.identity(), carol.identity()])
            .unwrap();
        // Moteur reconstruit depuis les clés (client web : IndexedDB) : les
        // groupes sont en mémoire volatile, on les réenregistre à l'identique.
        let mut alice2 = DringEngine::from_keys(
            alice.identity_secret_bytes(),
            alice.dh_secret_bytes(),
        );
        alice2.add_contact(bob.bundle()).unwrap();
        alice2.add_contact(carol.bundle()).unwrap();
        let mut members = vec![alice.identity(), bob.identity(), carol.identity()];
        members.sort_unstable();
        alice2.restore_group(gid, "équipe".into(), members);
        let envelopes = alice2.send_group(&gid, b"apres restauration", 2000).unwrap();
        assert_eq!(envelopes.len(), 2);
        deliver(&mut bob, &envelopes, 2000);
        let view = DringEngine::decode_group_message(&bob.pending_messages(2000)[0].ciphertext).unwrap();
        assert_eq!(view.group_id, gid);
        assert_eq!(view.sender, alice.identity());
        assert_eq!(view.text, b"apres restauration");
    }

    // ------------------------------------------------------------------
    // X3DH hybride post-quantique (PQXDH, feature "pq").
    // ------------------------------------------------------------------

    #[cfg(feature = "pq")]
    #[test]
    fn pqx_hybrid_session_roundtrip() {
        let (mut alice, mut bob) = linked_pair();
        // Le bundle annonce la clé KEM : la SessionRequest passe en 0x03
        // (0x04 avec signatures hybrides, feature "pqsig").
        assert!(bob.bundle().kem_spk.is_some());
        let envelope = alice.send(&bob.identity(), b"salut pq", 1000).unwrap();
        #[cfg(feature = "pqsig")]
        assert_eq!(envelope.ciphertext[0], 0x04);
        #[cfg(not(feature = "pqsig"))]
        assert_eq!(envelope.ciphertext[0], 0x03);
        bob.receive(&envelope, 1000).unwrap();
        assert_eq!(bob.pending_messages(1000)[0].ciphertext, b"salut pq");
        // Réponse Data classique sur la session hybride.
        let reply = bob.send(&alice.identity(), b"ok", 1001).unwrap();
        assert_eq!(reply.ciphertext[0], 0x02);
        alice.receive(&reply, 1001).unwrap();
        assert_eq!(alice.pending_messages(1001)[0].ciphertext, b"ok");
    }

    #[cfg(feature = "pq")]
    #[test]
    fn pqx_tampered_kem_ciphertext_rejected() {
        let (mut alice, mut bob) = linked_pair();
        let mut envelope = alice.send(&bob.identity(), b"pq", 1000).unwrap();
        // Ciphertext ML-KEM de la SPK falsifié (il suit l'en-tête hybride :
        // 137 + 1225 = 1362..2450, ou 3446 + 1225 = 4671..5759 avec la
        // signature ML-DSA de la trame 0x04) : rejet implicite, le secret
        // dérivé diffère et l'authentification du message échoue.
        let tamper_offset = if cfg!(feature = "pqsig") {
            1400 + prekeys::MLDSA_SIG_BYTES
        } else {
            1400
        };
        envelope.ciphertext[tamper_offset] ^= 0xFF;
        assert!(matches!(bob.receive(&envelope, 1000), Err(EngineError::Crypto)));
    }

    #[cfg(feature = "pq")]
    #[test]
    fn pqx_contact_without_kem_falls_back_to_classical() {
        // Bundle « ancien » (sans clé KEM) : signature de la SPK seule,
        // comme un client d'avant PQXDH. X3DH classique, wire 0x01.
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        let mut bob_bundle = bob.bundle();
        bob_bundle.kem_spk = None;
        // Un client d'avant PQXDH n'a pas non plus de clé ML-DSA : sans ce
        // retrait, la règle « deux signatures exigées » refuserait le
        // bundle (la signature ML-DSA de la SPK ne couvrirait plus le
        // même matériau une fois la clé KEM retirée).
        #[cfg(feature = "pqsig")]
        {
            bob_bundle.mldsa_pk = None;
            bob_bundle.mldsa_signature = None;
            bob_bundle.mldsa_spk_signature = None;
        }
        let bob_identity = keys::IdentityKeyPair::from_secret(bob.identity_secret_bytes());
        bob_bundle.signed_prekey_signature =
            bob_identity.sign(&bob_bundle.signed_prekey).to_bytes();
        alice.add_contact(bob_bundle).expect("bundle");
        bob.add_contact(alice.bundle()).expect("bundle");
        let envelope = alice.send(&bob.identity(), b"classique", 1000).unwrap();
        // Trame classique 0x01 ; 0x05 sous pqsig : la signature ML-DSA de
        // l'éphémère part toujours, même vers un pair sans clé KEM ni clé
        // ML-DSA (le destinataire vérifie avec la nôtre, annoncée dans
        // notre bundle).
        #[cfg(feature = "pqsig")]
        assert_eq!(envelope.ciphertext[0], 0x05);
        #[cfg(not(feature = "pqsig"))]
        assert_eq!(envelope.ciphertext[0], 0x01);
        bob.receive(&envelope, 1000).unwrap();
        assert_eq!(bob.pending_messages(1000)[0].ciphertext, b"classique");
    }

    #[cfg(feature = "pqsig")]
    #[test]
    fn pqsig_hybrid_session_roundtrip() {
        let (mut alice, mut bob) = linked_pair();
        // Le bundle annonce la clé ML-DSA : la SessionRequest porte les
        // deux signatures (0x04 avec KEM, 0x05 sinon).
        assert!(bob.bundle().mldsa_pk.is_some());
        let envelope = alice.send(&bob.identity(), b"salut hybride", 1000).unwrap();
        assert_eq!(envelope.ciphertext[0], 0x04);
        bob.receive(&envelope, 1000).unwrap();
        assert_eq!(bob.pending_messages(1000)[0].ciphertext, b"salut hybride");
        // Réponse Data classique sur la session hybride.
        let reply = bob.send(&alice.identity(), b"ok", 1001).unwrap();
        assert_eq!(reply.ciphertext[0], 0x02);
        alice.receive(&reply, 1001).unwrap();
        assert_eq!(alice.pending_messages(1001)[0].ciphertext, b"ok");
    }

    #[cfg(feature = "pqsig")]
    #[test]
    fn pqsig_downgraded_signature_rejected() {
        // Un attaquant retire la signature ML-DSA d'une trame 0x04 pour
        // la faire passer en 0x03 : le répondeur connaît une clé ML-DSA
        // pour l'expéditeur, la règle « deux signatures exigées » refuse.
        let (mut alice, mut bob) = linked_pair();
        let mut envelope = alice.send(&bob.identity(), b"pq", 1000).unwrap();
        assert_eq!(envelope.ciphertext[0], 0x04);
        let mldsa_len = prekeys::MLDSA_SIG_BYTES;
        let mut downgraded = vec![0x03];
        downgraded.extend_from_slice(&envelope.ciphertext[1..129]);
        downgraded.extend_from_slice(&envelope.ciphertext[129 + mldsa_len..]);
        envelope.ciphertext = downgraded;
        assert!(matches!(
            bob.receive(&envelope, 1000),
            Err(EngineError::Authentication)
        ));
    }

    #[cfg(feature = "pqsig")]
    #[test]
    fn pqsig_invalid_mldsa_bundle_rejected() {
        // Bundle avec clé ML-DSA mais signature ML-DSA falsifiée : refus
        // à l'ajout du contact (deux signatures exigées).
        let mut alice = DringEngine::new();
        let mut bundle = DringEngine::new().bundle();
        let sig = bundle.mldsa_signature.expect("bundle hybride");
        let mut bad = sig;
        bad[10] ^= 0xFF;
        bundle.mldsa_signature = Some(bad);
        assert!(matches!(
            alice.add_contact(bundle),
            Err(EngineError::Authentication)
        ));
    }

    #[cfg(feature = "pqsig")]
    #[test]
    fn pqsig_mldsa_key_stable_across_restart() {
        // La clé ML-DSA est dérivée du secret d'identité : deux moteurs
        // restaurés de la même identité annoncent la même clé publique.
        let (alice, _) = linked_pair();
        let restored = DringEngine::from_keys(
            alice.identity_secret_bytes(),
            alice.dh_secret_bytes(),
        );
        assert_eq!(alice.bundle().mldsa_pk, restored.bundle().mldsa_pk);
    }

    #[test]
    fn safety_number_is_symmetric_and_stable() {
        let (mut alice, bob) = linked_pair();
        let sa = alice.safety_number(&bob.identity()).unwrap();
        let sb = bob.safety_number(&alice.identity()).unwrap();
        assert_eq!(sa, sb);
        // 6 groupes de 5 chiffres.
        let groups: Vec<&str> = sa.split(' ').collect();
        assert_eq!(groups.len(), 6);
        assert!(
            groups.iter().all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())),
            "format attendu : 6 groupes de 5 chiffres, obtenu {sa}"
        );
        // Clés différentes -> empreinte différente. « other » doit être un
        // contact d'alice : safety_number refuse une identité inconnue.
        let other = DringEngine::new();
        alice.add_contact(other.bundle()).expect("valid bundle");
        assert_ne!(sa, alice.safety_number(&other.identity()).unwrap());
        assert!(matches!(
            alice.safety_number(&[9u8; 32]),
            Err(EngineError::UnknownContact)
        ));
    }
}
