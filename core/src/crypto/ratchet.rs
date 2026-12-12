//! Double Ratchet minimaliste, inspiré du protocole de Signal (auditable).
//!
//! Il ne s'agit pas d'une réimplémentation complète de libsignal : le MVP
//! s'appuiera sur libsignal pour l'interopérabilité. Ce module documente et
//! teste les invariants (forward secrecy, ratchet DH, clés sautées) avec les
//! bibliothèques RustCrypto, pour les transports P2P du moteur core.
//!
//! Ratchet hybride (feature "pq") : chaque clé de ratchet d'émission est une
//! paire (X25519, ML-KEM-768). À la création d'une nouvelle clé, la partie
//! encapsule ML-KEM contre la clé KEM du pair (annoncée dans son en-tête) ;
//! le ciphertext (1088 o) est répété dans chaque en-tête de l'époque
//! (tolérance aux pertes) et le secret KEM est mélangé au secret DH dans la
//! dérivation de racine (étiquette "dring-ratchet-pq"). Un attaquant doit
//! donc casser X25519 ET ML-KEM à CHAQUE étape du ratchet, pas seulement à
//! l'établissement initial.

use std::collections::HashMap;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::prekeys;
use super::{aead, keys};
#[cfg(feature = "pq")]
use super::pqx;

const MAX_SKIP: u32 = 1000;
type HmacSha256 = Hmac<Sha256>;

/// KDF_RK : racine du ratchet. Retourne (nouvelle racine, clé de chaîne).
/// Avec un secret KEM (ratchet hybride), IKM = DH ‖ KEM et l'étiquette
/// "dring-ratchet-pq" sépare les domaines avec le ratchet classique.
fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32], kem_out: Option<&[u8; 32]>) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(dh_out);
    if let Some(kem) = kem_out {
        ikm.extend_from_slice(kem);
    }
    let info: &[u8] =
        if kem_out.is_some() { b"dring-ratchet-pq" } else { b"dring-ratchet" };
    let hk = Hkdf::<Sha256>::new(Some(rk), &ikm);
    let mut okm = [0u8; 64];
    hk.expand(info, &mut okm).expect("64 bytes is a valid HKDF output");
    let mut new_rk = [0u8; 32];
    let mut ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    ck.copy_from_slice(&okm[32..]);
    (new_rk, ck)
}

/// KDF_CK : avance la chaîne. Retourne (clé de chaîne suivante, clé de message).
fn kdf_ck(ck: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
    let mut mac = HmacSha256::new_from_slice(ck).ok()?;
    mac.update(b"dring-message-key");
    let mk: [u8; 32] = mac.finalize().into_bytes().into();

    let mut mac = HmacSha256::new_from_slice(ck).ok()?;
    mac.update(b"dring-next-chain-key");
    let next: [u8; 32] = mac.finalize().into_bytes().into();
    Some((next, mk))
}

/// Nonce AEAD dérivé de la clé de message (12 octets).
fn nonce_for(mk: &[u8; 32]) -> [u8; 12] {
    let h = super::hash::hmac_sha256(mk, b"dring-aead-nonce");
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&h[..12]);
    nonce
}

/// En-tête de message : clé publique DH de l'émetteur, longueur de chaîne
/// précédente, numéro de message dans la chaîne, et en ratchet hybride la
/// clé KEM de l'émetteur (annoncée à chaque en-tête) et le ciphertext KEM
/// pour le pair (encapsulation contre la clé du pair, répétée dans
/// l'époque). Sans feature "pq", les deux champs restent None et l'en-tête
/// tient en 41 octets (octet de fanions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub dh_pub: [u8; 32],
    pub pn: u32,
    pub n: u32,
    /// Clé d'encapsulation ML-KEM de l'émetteur (ratchet hybride).
    pub kem_pk: Option<[u8; prekeys::KEM_PK_BYTES]>,
    /// Ciphertext ML-KEM encapsulé contre la clé du pair (ratchet hybride).
    pub kem_ct: Option<[u8; prekeys::KEM_CT_BYTES]>,
}

impl Header {
    /// Longueur encodée d'un en-tête à partir de son octet de fanions
    /// (bit 0 : clé KEM présente, bit 1 : ciphertext KEM présent).
    pub fn encoded_len(flags: u8) -> usize {
        41 + if flags & 1 != 0 { prekeys::KEM_PK_BYTES } else { 0 }
            + if flags & 2 != 0 { prekeys::KEM_CT_BYTES } else { 0 }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u8;
        if self.kem_pk.is_some() {
            flags |= 1;
        }
        if self.kem_ct.is_some() {
            flags |= 2;
        }
        let mut out = Vec::with_capacity(Self::encoded_len(flags));
        out.extend_from_slice(&self.dh_pub);
        out.extend_from_slice(&self.pn.to_be_bytes());
        out.extend_from_slice(&self.n.to_be_bytes());
        out.push(flags);
        if let Some(pk) = &self.kem_pk {
            out.extend_from_slice(pk);
        }
        if let Some(ct) = &self.kem_ct {
            out.extend_from_slice(ct);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 41 {
            return None;
        }
        let flags = bytes[40];
        if bytes.len() != Self::encoded_len(flags) {
            return None;
        }
        let mut dh_pub = [0u8; 32];
        dh_pub.copy_from_slice(&bytes[..32]);
        let mut pn = [0u8; 4];
        pn.copy_from_slice(&bytes[32..36]);
        let mut n = [0u8; 4];
        n.copy_from_slice(&bytes[36..40]);
        let mut rest = &bytes[41..];
        let kem_pk = if flags & 1 != 0 {
            let mut pk = [0u8; prekeys::KEM_PK_BYTES];
            pk.copy_from_slice(&rest[..prekeys::KEM_PK_BYTES]);
            rest = &rest[prekeys::KEM_PK_BYTES..];
            Some(pk)
        } else {
            None
        };
        let kem_ct = if flags & 2 != 0 {
            let mut ct = [0u8; prekeys::KEM_CT_BYTES];
            ct.copy_from_slice(&rest[..prekeys::KEM_CT_BYTES]);
            Some(ct)
        } else {
            None
        };
        Some(Self {
            dh_pub,
            pn: u32::from_be_bytes(pn),
            n: u32::from_be_bytes(n),
            kem_pk,
            kem_ct,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RatchetError {
    #[error("sending chain not initialised (call init_alice first)")]
    NoSendingChain,
    #[error("receiving chain not initialised")]
    NoReceivingChain,
    #[error("decryption failed (wrong key or tampered ciphertext)")]
    Decryption,
    #[error("too many skipped messages")]
    TooManySkipped,
    #[error("kdf failure")]
    Kdf,
    #[error("snapshot de session invalide")]
    Snapshot,
}

/// Clés sautées : (dh_pub, n) -> (clé de message, nonce AEAD).
type SkippedKeys = HashMap<([u8; 32], u32), ([u8; 32], [u8; 12])>;

/// Convertit un Vec d'octets en tableau de taille exacte (snapshot).
fn vec_arr<const N: usize>(v: Vec<u8>) -> Result<[u8; N], RatchetError> {
    v.try_into().map_err(|_| RatchetError::Snapshot)
}

/// Entrée de clé sautée sérialisée : ((dh_pub, n), (clé de message, nonce)).
type SkippedEntry = (([u8; 32], u32), ([u8; 32], [u8; 12]));

/// État sérialisable d'une session (persistance du moteur). Les champs KEM
/// (plus de 32 octets) passent en Vec<u8>, validés au chargement.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SessionSnapshot {
    pub rk: [u8; 32],
    pub cks: Option<[u8; 32]>,
    pub ckr: Option<[u8; 32]>,
    pub dhs_secret: [u8; 32],
    pub dhr: Option<[u8; 32]>,
    pub ns: u32,
    pub nr: u32,
    pub pn: u32,
    pub skipped: Vec<SkippedEntry>,
    pub peer_kem_pk: Option<Vec<u8>>,
    pub epoch_kem_ct: Option<Vec<u8>>,
    pub pending_kem_ss: Option<[u8; 32]>,
    #[cfg(feature = "pq")]
    pub kem_dk_bytes: Option<Vec<u8>>,
    #[cfg(feature = "pq")]
    pub kem_ek: Option<Vec<u8>>,
}

impl Session {
    /// État sérialisable de la session (persistance du moteur).
    pub fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            rk: self.rk,
            cks: self.cks,
            ckr: self.ckr,
            dhs_secret: self.dhs.secret_bytes(),
            dhr: self.dhr,
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            skipped: self.skipped.iter().map(|(k, v)| (*k, *v)).collect(),
            peer_kem_pk: self.peer_kem_pk.map(|k| k.to_vec()),
            epoch_kem_ct: self.epoch_kem_ct.map(|c| c.to_vec()),
            pending_kem_ss: self.pending_kem_ss,
            #[cfg(feature = "pq")]
            kem_dk_bytes: self
                .kem_dk
                .as_ref()
                .map(pqx::decapsulation_key_bytes)
                .map(|b| b.to_vec()),
            #[cfg(feature = "pq")]
            kem_ek: self.kem_ek.map(|k| k.to_vec()),
        }
    }

    /// Reconstitue une session depuis son état sérialisé.
    pub fn from_snapshot(s: SessionSnapshot) -> Result<Self, RatchetError> {
        let peer_kem_pk = match s.peer_kem_pk {
            Some(v) => Some(vec_arr(v)?),
            None => None,
        };
        let epoch_kem_ct = match s.epoch_kem_ct {
            Some(v) => Some(vec_arr(v)?),
            None => None,
        };
        #[cfg(feature = "pq")]
        let (kem_dk, kem_ek) = {
            let dk = match &s.kem_dk_bytes {
                Some(v) => {
                    let bytes: [u8; prekeys::KEM_DK_BYTES] =
                        v.as_slice().try_into().map_err(|_| RatchetError::Snapshot)?;
                    Some(pqx::decapsulation_key_from(&bytes).map_err(|_| RatchetError::Snapshot)?)
                }
                None => None,
            };
            let ek = match &s.kem_ek {
                Some(v) => Some(vec_arr(v.clone())?),
                None => None,
            };
            (dk, ek)
        };
        Ok(Self {
            rk: s.rk,
            cks: s.cks,
            ckr: s.ckr,
            dhs: keys::DhKeyPair::from_secret(s.dhs_secret),
            dhr: s.dhr,
            ns: s.ns,
            nr: s.nr,
            pn: s.pn,
            skipped: s.skipped.into_iter().collect(),
            peer_kem_pk,
            epoch_kem_ct,
            pending_kem_ss: s.pending_kem_ss,
            #[cfg(feature = "pq")]
            kem_dk,
            #[cfg(feature = "pq")]
            kem_ek,
        })
    }
}

/// Session Double Ratchet (hybride sous la feature "pq") entre deux
/// appareils.
pub struct Session {
    rk: [u8; 32],
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    dhs: keys::DhKeyPair,
    dhr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: SkippedKeys,
    /// Clé KEM du pair (ratchet hybride) : cible des encapsulations.
    peer_kem_pk: Option<[u8; prekeys::KEM_PK_BYTES]>,
    /// Ciphertext KEM à répéter dans chaque en-tête de l'époque courante.
    epoch_kem_ct: Option<[u8; prekeys::KEM_CT_BYTES]>,
    /// Secret KEM hérité de la SessionRequest (X3DH) : mélangé à la
    /// première étape de réception du répondeur.
    pending_kem_ss: Option<[u8; 32]>,
    /// Clé KEM de ma clé de ratchet d'émission courante (hybride).
    #[cfg(feature = "pq")]
    kem_dk: Option<pqx::KemDecapsulationKey>,
    #[cfg(feature = "pq")]
    kem_ek: Option<[u8; prekeys::KEM_PK_BYTES]>,
}

/// Nouvelle paire KEM pour une clé de ratchet d'émission.
#[cfg(feature = "pq")]
fn fresh_kem_pair() -> (pqx::KemDecapsulationKey, [u8; prekeys::KEM_PK_BYTES]) {
    let pair = pqx::generate();
    (pair.dk, pair.ek)
}

impl Session {
    /// Initialise la session côté initiateur (rôle "Alice"). En ratchet
    /// hybride : `peer_kem` = clé KEM du bundle du pair, `x3dh_kem_ss` =
    /// secret ML-KEM de la SessionRequest (0x03), mélangé à la première
    /// chaîne d'émission comme au calcul de SK.
    pub fn init_alice(
        shared_secret: &[u8; 32],
        remote_dh_pub: [u8; 32],
        peer_kem: Option<&[u8; prekeys::KEM_PK_BYTES]>,
        x3dh_kem_ss: Option<&[u8; 32]>,
    ) -> Self {
        let dhs = keys::DhKeyPair::generate();
        let dh_out = dhs.shared_secret(&remote_dh_pub);
        let (rk, cks) = kdf_rk(shared_secret, &dh_out, x3dh_kem_ss);
        #[cfg(feature = "pq")]
        let (kem_dk, kem_ek) = fresh_kem_pair();
        Self {
            rk,
            cks: Some(cks),
            ckr: None,
            dhs,
            dhr: Some(remote_dh_pub),
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
            peer_kem_pk: peer_kem.copied(),
            epoch_kem_ct: None,
            pending_kem_ss: None,
            #[cfg(feature = "pq")]
            kem_dk: Some(kem_dk),
            #[cfg(feature = "pq")]
            kem_ek: Some(kem_ek),
        }
    }

    /// Initialise la session côté destinataire (rôle "Bob") avec sa paire
    /// DH de ratchet initiale (la Signed PreKey) et, en hybride, la paire
    /// KEM de la SPK (`my_kem` = clé de décapsulation encodée + clé
    /// publique) plus le secret KEM de la SessionRequest, mélangé à la
    /// première étape de réception.
    pub fn init_bob(
        shared_secret: &[u8; 32],
        dh_pair: keys::DhKeyPair,
        pending_kem_ss: Option<&[u8; 32]>,
        my_kem: Option<(&[u8; prekeys::KEM_DK_BYTES], &[u8; prekeys::KEM_PK_BYTES])>,
    ) -> Self {
        #[cfg(not(feature = "pq"))]
        let _ = (pending_kem_ss, my_kem);
        #[cfg(feature = "pq")]
        let (kem_dk, kem_ek) = match my_kem {
            Some((dk_bytes, ek)) => (
                Some(
                    pqx::decapsulation_key_from(dk_bytes)
                        .expect("clé KEM de la SPK encodée par le moteur"),
                ),
                Some(*ek),
            ),
            None => (None, None),
        };
        Self {
            rk: *shared_secret,
            cks: None,
            ckr: None,
            dhs: dh_pair,
            dhr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
            peer_kem_pk: None,
            epoch_kem_ct: None,
            pending_kem_ss: pending_kem_ss.copied(),
            #[cfg(feature = "pq")]
            kem_dk,
            #[cfg(feature = "pq")]
            kem_ek,
        }
    }

    /// Clé KEM annoncée dans nos en-têtes (hybride uniquement).
    #[cfg(feature = "pq")]
    fn kem_ek_pub(&self) -> Option<[u8; prekeys::KEM_PK_BYTES]> {
        self.kem_ek
    }

    #[cfg(not(feature = "pq"))]
    fn kem_ek_pub(&self) -> Option<[u8; prekeys::KEM_PK_BYTES]> {
        None
    }

    /// Chiffre un message. L'en-tête est lié à l'AEAD (AAD) : toute
    /// altération de l'en-tête (y compris des champs KEM) invalide le
    /// déchiffrement.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<(Header, Vec<u8>), RatchetError> {
        let ck = self.cks.ok_or(RatchetError::NoSendingChain)?;
        let (next_ck, mk) = kdf_ck(&ck).ok_or(RatchetError::Kdf)?;
        let header = Header {
            dh_pub: self.dhs.public_bytes(),
            pn: self.pn,
            n: self.ns,
            kem_pk: self.kem_ek_pub(),
            kem_ct: self.epoch_kem_ct,
        };
        self.cks = Some(next_ck);
        self.ns += 1;

        let nonce = nonce_for(&mk);
        let full_aad = [aad, &header.encode()].concat();
        let ciphertext = aead::seal(&mk, &nonce, plaintext, &full_aad);
        Ok((header, ciphertext))
    }

    /// Déchiffre un message, avec ratchet DH (et KEM) et clés sautées.
    pub fn decrypt(&mut self, header: &Header, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, RatchetError> {
        if let Some(plaintext) = self.try_skipped(header, ciphertext, aad) {
            return Ok(plaintext);
        }
        if self.dhr != Some(header.dh_pub) {
            self.skip_message_keys(header.pn)?;
            self.dh_ratchet(header);
        }
        self.skip_message_keys(header.n)?;

        let ck = self.ckr.ok_or(RatchetError::NoReceivingChain)?;
        let (next_ck, mk) = kdf_ck(&ck).ok_or(RatchetError::Kdf)?;
        let nonce = nonce_for(&mk);
        let full_aad = [aad, &header.encode()].concat();
        let plaintext =
            aead::open(&mk, &nonce, ciphertext, &full_aad).map_err(|_| RatchetError::Decryption)?;
        self.ckr = Some(next_ck);
        self.nr += 1;
        Ok(plaintext)
    }

    fn try_skipped(&mut self, header: &Header, ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let (mk, nonce) = self.skipped.remove(&(header.dh_pub, header.n))?;
        let full_aad = [aad, &header.encode()].concat();
        aead::open(&mk, &nonce, ciphertext, &full_aad).ok()
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), RatchetError> {
        if self.nr + MAX_SKIP < until {
            return Err(RatchetError::TooManySkipped);
        }
        if let Some(ck) = self.ckr {
            while self.nr < until {
                let (next, mk) = kdf_ck(&ck).ok_or(RatchetError::Kdf)?;
                let nonce = nonce_for(&mk);
                let dh = self.dhr.ok_or(RatchetError::NoReceivingChain)?;
                self.skipped.insert((dh, self.nr), (mk, nonce));
                self.ckr = Some(next);
                self.nr += 1;
            }
        }
        Ok(())
    }

    /// Secret KEM pour la chaîne de réception : décapsulation du ciphertext
    /// de l'en-tête avec notre clé KEM d'émission courante, sinon le secret
    /// hérité de la SessionRequest (première étape du répondeur).
    #[cfg(feature = "pq")]
    fn recv_kem_secret(&mut self, header: &Header) -> Option<[u8; 32]> {
        match header.kem_ct {
            Some(ct) => {
                let ss = self.kem_dk.as_ref().map(|dk| pqx::decapsulate(dk, &ct));
                // Le secret hérité de la SessionRequest est caduc dès que
                // les en-têtes portent eux-mêmes les ciphertexts KEM.
                self.pending_kem_ss = None;
                ss
            }
            None => self.pending_kem_ss.take(),
        }
    }

    /// Secret KEM pour la nouvelle chaîne d'émission : encapsulation contre
    /// la clé KEM du pair (annoncée dans son en-tête). Sans clé du pair
    /// (session classique), la chaîne reste purement DH.
    #[cfg(feature = "pq")]
    fn send_kem_secret(&self) -> (Option<[u8; 32]>, Option<[u8; prekeys::KEM_CT_BYTES]>) {
        match self.peer_kem_pk {
            Some(ek) => {
                let (ct, ss) = pqx::encapsulate(&ek)
                    .expect("encapsulation ML-KEM : clé du pair de longueur vérifiée");
                (Some(ss), Some(ct))
            }
            None => (None, None),
        }
    }

    /// Ratchet DH (et KEM en hybride) : nouvelle chaîne de réception puis
    /// nouvelle paire d'émission.
    fn dh_ratchet(&mut self, header: &Header) {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(header.dh_pub);
        // La clé KEM du pair est mise à jour avec sa nouvelle clé de
        // ratchet (cible de nos prochaines encapsulations).
        self.peer_kem_pk = header.kem_pk;

        // Chaîne de réception : DH + éventuel secret KEM de l'en-tête.
        let dh_out = self.dhs.shared_secret(&header.dh_pub);
        #[cfg(feature = "pq")]
        let kem_out = self.recv_kem_secret(header);
        #[cfg(not(feature = "pq"))]
        let kem_out: Option<[u8; 32]> = None;
        let (rk, ckr) = kdf_rk(&self.rk, &dh_out, kem_out.as_ref());
        self.rk = rk;
        self.ckr = Some(ckr);

        // Nouvelle clé d'émission (DH + KEM) : le secret KEM de la chaîne
        // d'émission vient d'une encapsulation contre la clé du pair.
        self.dhs = keys::DhKeyPair::generate();
        #[cfg(feature = "pq")]
        let (kem_dk, kem_ek) = fresh_kem_pair();
        #[cfg(feature = "pq")]
        {
            self.kem_dk = Some(kem_dk);
            self.kem_ek = Some(kem_ek);
        }
        let dh_out = self.dhs.shared_secret(&header.dh_pub);
        #[cfg(feature = "pq")]
        let (kem_out, epoch_ct) = self.send_kem_secret();
        #[cfg(not(feature = "pq"))]
        let (kem_out, epoch_ct): (Option<[u8; 32]>, Option<[u8; prekeys::KEM_CT_BYTES]>) = (None, None);
        let (rk, cks) = kdf_rk(&self.rk, &dh_out, kem_out.as_ref());
        self.rk = rk;
        self.cks = Some(cks);
        self.epoch_kem_ct = epoch_ct;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pair() -> (Session, Session) {
        let shared = [7u8; 32]; // dérivé de X3DH en production
        let bob_dh = keys::DhKeyPair::generate();
        (
            Session::init_alice(&shared, bob_dh.public_bytes(), None, None),
            Session::init_bob(&shared, bob_dh, None, None),
        )
    }

    #[test]
    fn round_trip() {
        let (mut alice, mut bob) = test_pair();
        let (h1, c1) = alice.encrypt(b"hello", b"aad1").unwrap();
        let pt = bob.decrypt(&h1, &c1, b"aad1").unwrap();
        assert_eq!(pt, b"hello");
    }

    #[test]
    fn header_encoding_round_trip() {
        let h = Header { dh_pub: [1; 32], pn: 7, n: 9, kem_pk: None, kem_ct: None };
        let enc = h.encode();
        assert_eq!(enc.len(), 41);
        assert_eq!(Header::decode(&enc), Some(h));
        // Ratchet hybride : fanions + 1184 + 1088 octets.
        let h2 = Header {
            dh_pub: [2; 32],
            pn: 1,
            n: 2,
            kem_pk: Some([3; prekeys::KEM_PK_BYTES]),
            kem_ct: Some([4; prekeys::KEM_CT_BYTES]),
        };
        let enc2 = h2.encode();
        assert_eq!(enc2.len(), 41 + prekeys::KEM_PK_BYTES + prekeys::KEM_CT_BYTES);
        assert_eq!(Header::decode(&enc2), Some(h2));
    }

    #[test]
    fn dh_ratchet_bidirectional() {
        let (mut alice, mut bob) = test_pair();
        let (h1, c1) = alice.encrypt(b"msg1", b"").unwrap();
        bob.decrypt(&h1, &c1, b"").unwrap();
        let (h2, c2) = bob.encrypt(b"reply", b"").unwrap();
        let pt = alice.decrypt(&h2, &c2, b"").unwrap();
        assert_eq!(pt, b"reply");
        let (h3, c3) = alice.encrypt(b"msg2", b"").unwrap();
        let pt2 = bob.decrypt(&h3, &c3, b"").unwrap();
        assert_eq!(pt2, b"msg2");
    }

    #[test]
    fn tampering_detected() {
        let (mut alice, mut bob) = test_pair();
        let (h, mut c) = alice.encrypt(b"secret", b"").unwrap();
        c[0] ^= 0xFF;
        assert!(bob.decrypt(&h, &c, b"").is_err());
    }

    #[test]
    fn wrong_aad_rejected() {
        let (mut alice, mut bob) = test_pair();
        let (h, c) = alice.encrypt(b"secret", b"aad").unwrap();
        assert!(bob.decrypt(&h, &c, b"other-aad").is_err());
    }

    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_ratchet_round_trip() {
        // Session hybride : le secret KEM de la SessionRequest est mélangé
        // à la première chaîne, puis chaque ratchet encapsule ML-KEM.
        let shared = [7u8; 32];
        let kem = pqx::generate();
        let bob_dh = keys::DhKeyPair::generate();
        let mut alice = Session::init_alice(
            &shared,
            bob_dh.public_bytes(),
            Some(&kem.ek),
            Some(&[9u8; 32]),
        );
        let mut bob = Session::init_bob(
            &shared,
            bob_dh,
            Some(&[9u8; 32]),
            Some((&kem.dk_bytes(), &kem.ek)),
        );
        let (h1, c1) = alice.encrypt(b"m1", b"").unwrap();
        assert!(h1.kem_pk.is_some());
        assert!(h1.kem_ct.is_none()); // ciphertext KEM porté par la 0x03
        bob.decrypt(&h1, &c1, b"").unwrap();
        // Réponse de Bob : premier ratchet hybride (ct KEM dans l'en-tête).
        let (h2, c2) = bob.encrypt(b"r1", b"").unwrap();
        assert!(h2.kem_ct.is_some());
        assert_eq!(alice.decrypt(&h2, &c2, b"").unwrap(), b"r1");
        // Alice ratchet à son tour, puis plusieurs allers-retours.
        let (h3, c3) = alice.encrypt(b"m2", b"").unwrap();
        assert!(h3.kem_ct.is_some());
        bob.decrypt(&h3, &c3, b"").unwrap();
        let (h4, c4) = bob.encrypt(b"r2", b"").unwrap();
        assert_eq!(alice.decrypt(&h4, &c4, b"").unwrap(), b"r2");
        let (h5, c5) = alice.encrypt(b"m3", b"").unwrap();
        bob.decrypt(&h5, &c5, b"").unwrap();
        let (h6, c6) = bob.encrypt(b"r3", b"").unwrap();
        assert_eq!(alice.decrypt(&h6, &c6, b"").unwrap(), b"r3");
    }

    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_tampered_kem_ciphertext_rejected() {
        let shared = [7u8; 32];
        let kem = pqx::generate();
        let bob_dh = keys::DhKeyPair::generate();
        let mut alice = Session::init_alice(
            &shared,
            bob_dh.public_bytes(),
            Some(&kem.ek),
            Some(&[9u8; 32]),
        );
        let mut bob = Session::init_bob(
            &shared,
            bob_dh,
            Some(&[9u8; 32]),
            Some((&kem.dk_bytes(), &kem.ek)),
        );
        let (h1, c1) = alice.encrypt(b"m1", b"").unwrap();
        bob.decrypt(&h1, &c1, b"").unwrap();
        let (h2, mut c2) = bob.encrypt(b"r1", b"").unwrap();
        c2[0] ^= 0xFF;
        assert!(alice.decrypt(&h2, &c2, b"").is_err());
    }

    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_tampered_kem_ct_in_header_rejected() {
        // Le ciphertext KEM fait partie de l'en-tête lié à l'AEAD : sa
        // falsification invalide le déchiffrement (pas de mélange dérivé).
        let shared = [7u8; 32];
        let kem = pqx::generate();
        let bob_dh = keys::DhKeyPair::generate();
        let mut alice = Session::init_alice(
            &shared,
            bob_dh.public_bytes(),
            Some(&kem.ek),
            Some(&[9u8; 32]),
        );
        let mut bob = Session::init_bob(
            &shared,
            bob_dh,
            Some(&[9u8; 32]),
            Some((&kem.dk_bytes(), &kem.ek)),
        );
        let (h1, c1) = alice.encrypt(b"m1", b"").unwrap();
        bob.decrypt(&h1, &c1, b"").unwrap();
        let (mut h2, c2) = bob.encrypt(b"r1", b"").unwrap();
        if let Some(ct) = h2.kem_ct.as_mut() {
            ct[5] ^= 0xFF;
        }
        assert!(alice.decrypt(&h2, &c2, b"").is_err());
    }
}
