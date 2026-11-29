//! Assemblage du moteur Dring : le client complet.
//!
//! `DringEngine` relie identités, Double Ratchet, file d'envoi et boîte de
//! réception en une machine à états unique, indépendante des transports :
//! elle produit des enveloppes à remettre au transport choisi (TCP, Tor,
//! P2P local, mesh) et accepte les enveloppes reçues de n'importe lequel.
//!
//! Établissement de session (X3DH simplifié, sans prekeys) :
//! 1. chaque identité publie un bundle signé : clé Ed25519 + clé X25519 statique ;
//! 2. l'initiateur génère une clé X25519 éphémère, calcule DH(éphémère, statique
//!    du pair) et en dérive le secret de ratchet (HKDF-SHA256) ;
//! 3. la SessionRequest porte l'éphémère signée par l'identité Ed25519 :
//!    le pair vérifie la signature, recalcule le secret et ouvre sa session.
//!
//! Limites assumées (documentées) : pas de prekeys one-time (pas de résistance
//! KCI complète), l'intégration libsignal/X3DH complet est planifiée. La
//! vérification hors bande des clés publiques (QR, safety number) reste
//! recommandée.
//!
//! Format filaire des messages (à l'intérieur de l'enveloppe, donc invisible
//! des relais) :
//!   0x01 SessionRequest : [0x01][sender 32][eph 32][sig 64][header 40][ct]
//!   0x02 Data           : [0x02][sender 32][header 40][ct]
//! L'identité de l'expéditeur est portée dans le message (visible du
//! destinataire uniquement) tandis que le champ sender de l'enveloppe peut
//! être scellé (sealed sender) : les relais ne voient aucun identité.

use std::collections::HashMap;

use crate::crypto::ratchet::{Header, Session};
use crate::crypto::{hash, keys};
use crate::sync::envelope::Envelope;
use crate::sync::mailbox::Mailbox;
use crate::sync::outbox::Outbox;

/// Durée de vie par défaut d'un message (7 jours, purge RGPD).
pub const MESSAGE_TTL_SECS: u64 = 7 * 24 * 3600;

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
}

/// Bundle public d'identité, à partager par QR code ou lien d'invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityBundle {
    /// Clé publique Ed25519 (identité).
    pub identity: [u8; 32],
    /// Clé publique X25519 statique (établissement de session).
    pub dh_static: [u8; 32],
    /// Signature Ed25519 de `dh_static` par `identity`.
    pub signature: [u8; 64],
}

/// Contact vérifié (bundle authentifié).
#[derive(Clone, Copy, Debug)]
pub struct Contact {
    pub identity: [u8; 32],
    pub dh_static: [u8; 32],
}

/// Message applicatif sérialisable.
#[derive(Clone, Debug)]
pub enum EngineMessage {
    SessionRequest {
        sender: [u8; 32],
        eph_pub: [u8; 32],
        signature: [u8; 64],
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
            Self::SessionRequest { sender, eph_pub, signature, header, ciphertext } => {
                let mut out = vec![0x01];
                out.extend_from_slice(sender);
                out.extend_from_slice(eph_pub);
                out.extend_from_slice(signature);
                out.extend_from_slice(&header.encode());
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
            Some(0x01) if bytes.len() >= 169 => {
                let mut sender = [0u8; 32];
                sender.copy_from_slice(&bytes[1..33]);
                let mut eph_pub = [0u8; 32];
                eph_pub.copy_from_slice(&bytes[33..65]);
                let mut signature = [0u8; 64];
                signature.copy_from_slice(&bytes[65..129]);
                let header = Header::decode(&bytes[129..169]).ok_or(EngineError::Malformed)?;
                Ok(Self::SessionRequest { sender, eph_pub, signature, header, ciphertext: bytes[169..].to_vec() })
            }
            Some(0x02) if bytes.len() >= 73 => {
                let mut sender = [0u8; 32];
                sender.copy_from_slice(&bytes[1..33]);
                let header = Header::decode(&bytes[33..73]).ok_or(EngineError::Malformed)?;
                Ok(Self::Data { sender, header, ciphertext: bytes[73..].to_vec() })
            }
            _ => Err(EngineError::Malformed),
        }
    }
}

/// Machine à états du client Dring.
pub struct DringEngine {
    identity: keys::IdentityKeyPair,
    dh_static: keys::DhKeyPair,
    contacts: HashMap<[u8; 32], Contact>,
    sessions: HashMap<[u8; 32], Session>,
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
        let next_id = u64::from_be_bytes(identity.public_bytes()[..8].try_into().expect("8 bytes"));
        Self {
            identity,
            dh_static,
            contacts: HashMap::new(),
            sessions: HashMap::new(),
            outbox: Outbox::default(),
            mailbox: Mailbox::new(),
            next_id,
        }
    }

    /// Identité locale (clé publique Ed25519).
    pub fn identity(&self) -> [u8; 32] {
        self.identity.public_bytes()
    }

    /// Bundle public à diffuser (QR code, lien d'invitation).
    pub fn bundle(&self) -> IdentityBundle {
        let dh_static = self.dh_static.public_bytes();
        let signature = self.identity.sign(&dh_static).to_bytes();
        IdentityBundle { identity: self.identity.public_bytes(), dh_static, signature }
    }

    /// Enregistre un contact après vérification de son bundle signé.
    pub fn add_contact(&mut self, bundle: IdentityBundle) -> Result<Contact, EngineError> {
        let signature = ed25519_dalek::Signature::from_bytes(&bundle.signature);
        if !keys::IdentityKeyPair::verify(&bundle.identity, &bundle.dh_static, &signature) {
            return Err(EngineError::Authentication);
        }
        let contact = Contact { identity: bundle.identity, dh_static: bundle.dh_static };
        self.contacts.insert(bundle.identity, contact);
        Ok(contact)
    }

    /// Chiffre, met en file et renvoie l'enveloppe à transmettre.
    pub fn send(&mut self, to: &[u8; 32], plaintext: &[u8], now: u64) -> Result<Envelope, EngineError> {
        let payload = if let Some(session) = self.sessions.get_mut(to) {
            let (header, ciphertext) = session.encrypt(plaintext, &[]).map_err(|_| EngineError::Crypto)?;
            EngineMessage::Data { sender: self.identity(), header, ciphertext }.serialize()
        } else {
            let contact = *self.contacts.get(to).ok_or(EngineError::UnknownContact)?;
            // X3DH simplifié : DH(éphémère, statique du pair).
            let eph = keys::DhKeyPair::generate();
            let shared = eph.shared_secret(&contact.dh_static);
            let sk = hash::hkdf_sha256(&[], &shared, b"dring-session-v1", 32);
            let mut sk32 = [0u8; 32];
            sk32.copy_from_slice(&sk);
            let mut session = Session::init_alice(&sk32, contact.dh_static);
            let (header, ciphertext) = session.encrypt(plaintext, &[]).map_err(|_| EngineError::Crypto)?;
            self.sessions.insert(*to, session);
            EngineMessage::SessionRequest {
                sender: self.identity(),
                eph_pub: eph.public_bytes(),
                signature: self.identity.sign(&eph.public_bytes()).to_bytes(),
                header,
                ciphertext,
            }
            .serialize()
        };

        self.next_id = self.next_id.wrapping_add(1);
        let envelope = Envelope {
            id: self.next_id,
            recipient: *to,
            sender: self.identity(),
            ciphertext: payload,
            created_at: now,
            expires_at: now + MESSAGE_TTL_SECS,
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
            EngineMessage::SessionRequest { sender, eph_pub, signature, header, ciphertext } => {
                let signature = ed25519_dalek::Signature::from_bytes(&signature);
                if !keys::IdentityKeyPair::verify(&sender, &eph_pub, &signature) {
                    return Err(EngineError::Authentication);
                }
                // L'expéditeur doit être un contact connu (pas d'inconnus par défaut).
                let contact = *self.contacts.get(&sender).ok_or(EngineError::UnknownContact)?;
                let shared = self.dh_static.shared_secret(&eph_pub);
                let sk = hash::hkdf_sha256(&[], &shared, b"dring-session-v1", 32);
                let mut sk32 = [0u8; 32];
                sk32.copy_from_slice(&sk);
                let mut session = Session::init_bob(&sk32, self.dh_static.clone());
                let plaintext = session.decrypt(&header, &ciphertext, &[]).map_err(|_| EngineError::Crypto)?;
                self.sessions.insert(sender, session);
                (sender, plaintext)
            }
            EngineMessage::Data { sender, header, ciphertext } => {
                let session = self.sessions.get_mut(&sender).ok_or(EngineError::NoSession)?;
                let plaintext = session.decrypt(&header, &ciphertext, &[]).map_err(|_| EngineError::Crypto)?;
                (sender, plaintext)
            }
        };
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
        let envelope = alice.send(&bob.identity(), b"après", 1005).unwrap();
        bob.receive(&envelope, 1005).unwrap();
        assert_eq!(bob.pending_messages(1005).last().unwrap().ciphertext, b"après");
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
}
