//! Persistance du moteur (v1) : état sérialisable en JSON pour le
//! stockage local de l'hôte (IndexedDB côté web, fichier/coffre côté
//! natif). Contenu : identités (secrets Ed25519/X25519), Signed PreKey
//! (paire + signature, clé KEM PQXDH sous feature "pq"), lot de One-Time
//! PreKeys non consommées, sessions Double Ratchet par pair, contacts
//! vérifiés, groupes pairwise (fan-out) et dédup de groupe.
//!
//! La reprise est transparente : le bundle publié est IDENTIQUE après un
//! aller-retour snapshot (plus besoin de ré-échanger les bundles à chaque
//! lancement) et les sessions ratchetées continuent de déchiffrer.
//!
//! Limites v1 : l'état MLS (mls_groups) reste volatile (le groupe se
//! retrouve via un welcome), la boîte d'envoi (outbox), la boîte de
//! réception et les fichiers en cours ne sont pas persistés. Les champs
//! de plus de 32 octets passent en Vec<u8>, validés au chargement.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::groups::Group;
use super::{Contact, DringEngine, EngineError};
use crate::crypto::keys;
use crate::crypto::ratchet::{Session, SessionSnapshot};
#[cfg(feature = "pq")]
use crate::crypto::{pqx, prekeys};

/// Compatibilité features au moment de la capture : bit 0 = pq (PQXDH),
/// bit 1 = pqsig (signatures hybrides). Un snapshot chargé dans un build
/// aux features différentes est refusé (les formats de trames diffèrent).
fn flags_actuels() -> u8 {
    (if cfg!(feature = "pq") { 1 } else { 0 }) | (if cfg!(feature = "pqsig") { 2 } else { 0 })
}

/// Contact vérifié, sérialisable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactSnapshot {
    pub identity: [u8; 32],
    pub dh_static: [u8; 32],
    pub signed_prekey: [u8; 32],
    #[cfg(feature = "pq")]
    pub kem_spk: Option<Vec<u8>>,
    #[cfg(feature = "pqsig")]
    pub mldsa_pk: Option<Vec<u8>>,
    pub one_time_prekey: Option<([u8; 32], u64)>,
}

impl ContactSnapshot {
    fn from_contact(c: &Contact) -> Self {
        Self {
            identity: c.identity,
            dh_static: c.dh_static,
            signed_prekey: c.signed_prekey,
            #[cfg(feature = "pq")]
            kem_spk: c.kem_spk.map(|k| k.to_vec()),
            #[cfg(feature = "pqsig")]
            mldsa_pk: c.mldsa_pk.map(|k| k.to_vec()),
            one_time_prekey: c.one_time_prekey,
        }
    }

    fn into_contact(self) -> Result<Contact, EngineError> {
        Ok(Contact {
            identity: self.identity,
            dh_static: self.dh_static,
            signed_prekey: self.signed_prekey,
            #[cfg(feature = "pq")]
            kem_spk: match self.kem_spk {
                Some(v) => Some(v.try_into().map_err(|_| EngineError::Snapshot)?),
                None => None,
            },
            #[cfg(feature = "pqsig")]
            mldsa_pk: match self.mldsa_pk {
                Some(v) => Some(v.try_into().map_err(|_| EngineError::Snapshot)?),
                None => None,
            },
            one_time_prekey: self.one_time_prekey,
        })
    }
}

/// Groupe pairwise (fan-out), sérialisable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupSnapshot {
    pub id: [u8; 32],
    pub name: String,
    pub members: Vec<[u8; 32]>,
    pub next_seq: u64,
}

impl GroupSnapshot {
    fn from_group(g: &Group) -> Self {
        Self {
            id: g.id,
            name: g.name.clone(),
            members: g.members.clone(),
            next_seq: g.next_seq,
        }
    }

    fn into_group(self) -> Group {
        Group { id: self.id, name: self.name, members: self.members, next_seq: self.next_seq }
    }
}

/// État complet sérialisable du moteur (version 1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngineSnapshot {
    pub version: u8,
    /// Compatibilité features (voir flags_actuels).
    pub flags: u8,
    pub identity_secret: [u8; 32],
    pub dh_static_secret: [u8; 32],
    pub spk_secret: [u8; 32],
    pub spk_signature: Vec<u8>,
    #[cfg(feature = "pq")]
    pub kem_spk_dk: Vec<u8>,
    #[cfg(feature = "pq")]
    pub kem_spk_ek: Vec<u8>,
    /// One-Time PreKeys non consommées : (identifiant, secret).
    pub one_time: Vec<(u64, [u8; 32])>,
    pub next_prekey_id: u64,
    /// Compteur d'identifiants d'enveloppes : sa perte ferait réutiliser
    /// des identifiants déjà vus par les boîtes de réception (dédup).
    pub next_id: u64,
    pub contacts: Vec<ContactSnapshot>,
    pub sessions: Vec<([u8; 32], SessionSnapshot)>,
    pub groups: Vec<GroupSnapshot>,
    pub group_seen: Vec<([u8; 32], [u8; 32], u64)>,
}

impl DringEngine {
    /// État sérialisable : prékeys, sessions, contacts, groupes pairwise.
    pub fn snapshot(&self) -> EngineSnapshot {
        EngineSnapshot {
            version: 1,
            flags: flags_actuels(),
            identity_secret: self.identity.secret_bytes(),
            dh_static_secret: self.dh_static.secret_bytes(),
            spk_secret: self.signed_prekey.secret_bytes(),
            spk_signature: self.signed_prekey_signature.to_vec(),
            #[cfg(feature = "pq")]
            kem_spk_dk: pqx::decapsulation_key_bytes(&self.kem_spk.dk).to_vec(),
            #[cfg(feature = "pq")]
            kem_spk_ek: self.kem_spk.ek.to_vec(),
            one_time: self
                .one_time
                .iter()
                .map(|(&id, pair)| (id, pair.secret_bytes()))
                .collect(),
            next_prekey_id: self.next_prekey_id,
            next_id: self.next_id,
            contacts: self.contacts.values().map(ContactSnapshot::from_contact).collect(),
            sessions: self
                .sessions
                .iter()
                .map(|(&peer, session)| (peer, session.snapshot()))
                .collect(),
            groups: self.groups.values().map(GroupSnapshot::from_group).collect(),
            group_seen: self.group_seen.iter().copied().collect(),
        }
    }

    /// Sérialise l'état en JSON (stockage local de l'hôte).
    pub fn snapshot_json(&self) -> Vec<u8> {
        serde_json::to_vec(&self.snapshot()).expect("état du moteur sérialisable")
    }

    /// Recharge un moteur depuis son état. Les prekeys et les sessions
    /// sont restaurées : le bundle publié redevient identique (plus de
    /// ré-échange de bundles après redémarrage) et les conversations en
    /// cours continuent de déchiffrer.
    pub fn restore(snap: EngineSnapshot) -> Result<Self, EngineError> {
        if snap.version != 1 || snap.flags != flags_actuels() {
            return Err(EngineError::Snapshot);
        }
        let spk_signature: [u8; 64] =
            snap.spk_signature.try_into().map_err(|_| EngineError::Snapshot)?;
        let mut e = DringEngine::from_parts(
            keys::IdentityKeyPair::from_secret(snap.identity_secret),
            keys::DhKeyPair::from_secret(snap.dh_static_secret),
        );
        e.signed_prekey = keys::DhKeyPair::from_secret(snap.spk_secret);
        e.signed_prekey_signature = spk_signature;
        #[cfg(feature = "pq")]
        {
            let dk_bytes: [u8; prekeys::KEM_DK_BYTES] =
                snap.kem_spk_dk.try_into().map_err(|_| EngineError::Snapshot)?;
            let dk = pqx::decapsulation_key_from(&dk_bytes).map_err(|_| EngineError::Snapshot)?;
            let ek: [u8; prekeys::KEM_PK_BYTES] =
                snap.kem_spk_ek.try_into().map_err(|_| EngineError::Snapshot)?;
            e.kem_spk = pqx::KemSpk { dk, ek };
        }
        e.one_time = snap
            .one_time
            .into_iter()
            .map(|(id, secret)| (id, keys::DhKeyPair::from_secret(secret)))
            .collect();
        e.next_prekey_id = snap.next_prekey_id;
        e.next_id = snap.next_id;
        e.contacts = snap
            .contacts
            .into_iter()
            .map(|c| Ok((c.identity, c.into_contact()?)))
            .collect::<Result<HashMap<_, _>, EngineError>>()?;
        e.sessions = snap
            .sessions
            .into_iter()
            .map(|(peer, s)| {
                Ok((peer, Session::from_snapshot(s).map_err(|_| EngineError::Snapshot)?))
            })
            .collect::<Result<HashMap<_, _>, EngineError>>()?;
        e.groups = snap.groups.into_iter().map(|g| (g.id, g.into_group())).collect();
        e.group_seen = snap.group_seen.into_iter().collect();
        Ok(e)
    }

    /// Recharge depuis le JSON produit par snapshot_json.
    pub fn from_snapshot_json(bytes: &[u8]) -> Result<Self, EngineError> {
        let snap: EngineSnapshot =
            serde_json::from_slice(bytes).map_err(|_| EngineError::Snapshot)?;
        Self::restore(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_restore_reprend_prekeys_et_session() {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).expect("bundle");
        bob.add_contact(alice.bundle()).expect("bundle");
        let env = alice.send(&bob.identity(), b"premier", 1000).expect("envoi");
        bob.receive(&env, 1000).expect("reception");

        let bytes = bob.snapshot_json();
        let mut bob2 = DringEngine::from_snapshot_json(&bytes).expect("restore");
        // Même identité, même bundle : plus de ré-échange après redémarrage.
        assert_eq!(bob2.identity(), bob.identity());
        assert_eq!(bob2.bundle(), bob.bundle());
        // La session ratchetée survit au rechargement.
        let env2 = alice.send(&bob.identity(), b"encore", 1001).expect("envoi");
        bob2.receive(&env2, 1001).expect("reception");
        assert_eq!(bob2.pending_messages(1001)[0].ciphertext, b"encore");
    }

    #[test]
    fn snapshot_conserve_groupes_et_sequence() {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).expect("bundle");
        bob.add_contact(alice.bundle()).expect("bundle");
        let gid = alice.create_group("equipe", &[bob.identity()]).expect("groupe");
        let envs = alice.send_group(&gid, b"bonjour", 1000).expect("envoi");
        for env in &envs {
            bob.receive(env, 1000).expect("reception groupe");
        }
        // Rechargement d'Alice : la séquence de groupe continue (pas de
        // collision de dédup chez Bob).
        let bytes = alice.snapshot_json();
        let mut alice2 = DringEngine::from_snapshot_json(&bytes).expect("restore");
        assert_eq!(alice2.groups.len(), 1);
        let envs2 = alice2.send_group(&gid, b"suite", 1001).expect("envoi");
        for env in &envs2 {
            bob.receive(env, 1001).expect("reception groupe");
        }
        // Les messages de groupe sont stockés telle quelle (trame 0x10,
        // décodée par le client) : vérifier la trame, pas le texte brut.
        let msgs = bob.pending_messages(1001);
        let frame = crate::engine::groups::decode(&msgs.last().expect("message").ciphertext)
            .expect("trame de groupe");
        assert_eq!(frame.seq, 1);
        assert_eq!(frame.text, b"suite");
    }

    #[test]
    fn snapshot_incompatible_rejete() {
        // Flags impossibles (ou champs manquants dans un build tout activé)
        // : refus propre, jamais de panique au chargement.
        let mauvais: &[u8] =
            br#"{"version":1,"flags":3,"identity_secret":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}"#;
        assert!(matches!(
            DringEngine::from_snapshot_json(mauvais),
            Err(EngineError::Snapshot)
        ));
    }
}
