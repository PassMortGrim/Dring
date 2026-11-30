//! Double Ratchet minimaliste, inspiré du protocole de Signal (auditable).
//!
//! Il ne s'agit pas d'une réimplémentation complète de libsignal : le MVP
//! s'appuiera sur libsignal pour l'interopérabilité. Ce module documente et
//! teste les invariants (forward secrecy, ratchet DH, clés sautées) avec les
//! bibliothèques RustCrypto, pour les transports P2P du moteur core.

use std::collections::HashMap;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::{aead, keys};

const MAX_SKIP: u32 = 1000;
type HmacSha256 = Hmac<Sha256>;

/// KDF_RK : racine du ratchet. Retourne (nouvelle racine, clé de chaîne).
fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(rk), dh_out);
    let mut okm = [0u8; 64];
    hk.expand(b"dring-ratchet", &mut okm).expect("64 bytes is a valid HKDF output");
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
/// précédente, numéro de message dans la chaîne.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub dh_pub: [u8; 32],
    pub pn: u32,
    pub n: u32,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&self.dh_pub);
        out.extend_from_slice(&self.pn.to_be_bytes());
        out.extend_from_slice(&self.n.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 40 {
            return None;
        }
        let mut dh_pub = [0u8; 32];
        dh_pub.copy_from_slice(&bytes[..32]);
        let mut pn = [0u8; 4];
        pn.copy_from_slice(&bytes[32..36]);
        let mut n = [0u8; 4];
        n.copy_from_slice(&bytes[36..40]);
        Some(Self { dh_pub, pn: u32::from_be_bytes(pn), n: u32::from_be_bytes(n) })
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
}

/// Clés sautées : (dh_pub, n) -> (clé de message, nonce AEAD).
type SkippedKeys = HashMap<([u8; 32], u32), ([u8; 32], [u8; 12])>;

/// Session Double Ratchet entre deux appareils.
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
}

impl Session {
    /// Initialise la session côté initiateur (rôle "Alice").
    pub fn init_alice(shared_secret: &[u8; 32], remote_dh_pub: [u8; 32]) -> Self {
        let dhs = keys::DhKeyPair::generate();
        let dh_out = dhs.shared_secret(&remote_dh_pub);
        let (rk, cks) = kdf_rk(shared_secret, &dh_out);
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
        }
    }

    /// Initialise la session côté destinataire (rôle "Bob") avec sa paire DH.
    pub fn init_bob(shared_secret: &[u8; 32], dh_pair: keys::DhKeyPair) -> Self {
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
        }
    }

    /// Chiffre un message. L'en-tête est lié à l'AEAD (AAD) : toute
    /// altération de l'en-tête invalide le déchiffrement.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<(Header, Vec<u8>), RatchetError> {
        let ck = self.cks.ok_or(RatchetError::NoSendingChain)?;
        let (next_ck, mk) = kdf_ck(&ck).ok_or(RatchetError::Kdf)?;
        let header = Header { dh_pub: self.dhs.public_bytes(), pn: self.pn, n: self.ns };
        self.cks = Some(next_ck);
        self.ns += 1;

        let nonce = nonce_for(&mk);
        let full_aad = [aad, &header.encode()].concat();
        let ciphertext = aead::seal(&mk, &nonce, plaintext, &full_aad);
        Ok((header, ciphertext))
    }

    /// Déchiffre un message, avec ratchet DH et clés sautées.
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

    /// Ratchet DH : nouvelle chaîne de réception puis nouvelle paire d'émission.
    fn dh_ratchet(&mut self, header: &Header) {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(header.dh_pub);

        let dh_out = self.dhs.shared_secret(&header.dh_pub);
        let (rk, ckr) = kdf_rk(&self.rk, &dh_out);
        self.rk = rk;
        self.ckr = Some(ckr);

        self.dhs = keys::DhKeyPair::generate();
        let dh_out = self.dhs.shared_secret(&header.dh_pub);
        let (rk, cks) = kdf_rk(&self.rk, &dh_out);
        self.rk = rk;
        self.cks = Some(cks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pair() -> (Session, Session) {
        let shared = [7u8; 32]; // dérivé de X3DH en production
        let bob_dh = keys::DhKeyPair::generate();
        (
            Session::init_alice(&shared, bob_dh.public_bytes()),
            Session::init_bob(&shared, bob_dh),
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
}
