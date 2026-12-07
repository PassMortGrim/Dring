//! Groupes MLS dans le moteur (cf. crate::mls_group et docs/mls-v1.md).
//!
//! Les trames MLS circulent dans les enveloppes pairwise existantes
//! (chiffrées Double Ratchet pour chaque membre, comme le fan-out des
//! groupes 0x10) : commit 0x21 vers les membres concernés, welcome 0x22
//! vers le seul nouveau membre, message applicatif 0x23 vers tous. Le
//! receive du moteur route ces trames : un welcome déclenche le join, un
//! commit est appliqué au groupe connu, un 0x23 est déchiffré puis déposé
//! en boîte de réception avec l'identité MLS de l'expéditeur.
//!
//! L'état MLS est en mémoire volatile (même modèle que les sessions
//! ratchet). Le secret de feuille est dérivé de façon déterministe du
//! secret d'identité : le KeyPackage publié reste valable après
//! redémarrage, un welcome reçu plus tard fonctionne toujours.
//!
//! Contrainte v0 : la diffusion pairwise suppose que chaque membre MLS est
//! aussi un contact (session Double Ratchet possible). La capacité des
//! groupes garde toujours au moins une feuille libre pour une invitation.

use rand_core::OsRng;
use sha2::{Digest, Sha256};

use crate::mls_group::{self, KeyPackage, MlsGroup, SUITE_CLASSIC};
use crate::sync::envelope::Envelope;

use super::{keys, DringEngine, EngineError, MESSAGE_TTL_SECS};

/// Résultat de la création d'un groupe MLS par le fondateur.
#[derive(Clone, Debug)]
pub struct MlsGroupCreated {
    /// Identifiant du groupe (clé publique X25519 fraîche).
    pub group_id: [u8; 32],
    /// Un welcome par invité, associé à l'identité du destinataire. Le
    /// transport est libre (enveloppe pairwise, fichier, QR...) : le
    /// receive du destinataire déclenche le join au premier passage.
    pub welcomes: Vec<([u8; 32], Vec<u8>)>,
}

/// Étiquette de dérivation du secret de feuille MLS du moteur.
const LEAF_INFO: &[u8] = b"dring-engine-mls-leaf-v1";

impl DringEngine {
    /// Secret de feuille MLS, dérivé du secret d'identité : stable d'un
    /// lancement à l'autre, sans persistance dédiée.
    fn mls_leaf_sk(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(LEAF_INFO);
        h.update(self.identity_secret_bytes());
        h.finalize().into()
    }

    /// KeyPackage MLS de ce moteur (suite classique, feuille dérivée).
    fn mls_leaf_package(&self) -> KeyPackage {
        let leaf_sk = self.mls_leaf_sk();
        mls_group::leaf_key_package(&self.identity_secret_bytes(), &leaf_sk, SUITE_CLASSIC)
    }

    /// KeyPackage MLS encodé de ce moteur, à remettre à un fondateur.
    pub fn mls_key_package(&self) -> Vec<u8> {
        self.mls_leaf_package().to_bytes()
    }

    /// Crée un groupe MLS dont ce moteur est le fondateur (feuille 0).
    /// `member_packages` : KeyPackages encodés des invités (le
    /// `mls_key_package` de chacun).
    pub fn mls_create_group(
        &mut self,
        member_packages: &[Vec<u8>],
    ) -> Result<MlsGroupCreated, EngineError> {
        if member_packages.is_empty() {
            return Err(EngineError::Malformed);
        }
        let mut members = Vec::with_capacity(member_packages.len() + 1);
        members.push(self.mls_leaf_package());
        for bytes in member_packages {
            members.push(KeyPackage::from_bytes(bytes)?);
        }
        // Capacité = puissance de 2 avec toujours une feuille libre en
        // réserve pour une future invitation (borne 256 de mls_group).
        let capacity = (members.len() + 1).next_power_of_two().max(4);
        let group_id = keys::DhKeyPair::generate().public_bytes();
        let (group, welcomes) = MlsGroup::new_group(
            SUITE_CLASSIC,
            group_id,
            self.identity_secret_bytes(),
            0,
            &members,
            capacity,
            &mut OsRng,
        )?;
        // Un welcome par feuille occupée hors fondateur, dans l'ordre des
        // invités (les feuilles libres ne produisent rien).
        let mut out = Vec::with_capacity(welcomes.len());
        for (welcome, member) in welcomes.into_iter().zip(members.iter().skip(1)) {
            out.push((member.identity_pk, welcome));
        }
        self.mls_groups.insert(group_id, group);
        Ok(MlsGroupCreated { group_id, welcomes: out })
    }

    /// Rejoint un groupe MLS à partir d'un welcome reçu. Le receive appelle
    /// déjà ce chemin via le routage 0x22 ; la méthode reste publique pour
    /// un traitement hors flux (fichier, QR).
    pub fn mls_join(&mut self, welcome: &[u8]) -> Result<[u8; 32], EngineError> {
        let group = MlsGroup::join(welcome, self.mls_leaf_sk(), self.identity_secret_bytes())?;
        let id = group.group_id();
        self.mls_groups.insert(id, group);
        Ok(id)
    }

    /// Ajoute un membre (KeyPackage encodé) : renvoie les enveloppes à
    /// transmettre (commit vers les membres actuels, welcome vers le seul
    /// nouveau membre).
    pub fn mls_add_member(
        &mut self,
        group_id: &[u8; 32],
        package: &[u8],
        now: u64,
    ) -> Result<Vec<Envelope>, EngineError> {
        let kp = KeyPackage::from_bytes(package)?;
        let new_identity = kp.identity_pk;
        let (commit, welcome) = {
            let group = self.mls_groups.get_mut(group_id).ok_or(EngineError::UnknownGroup)?;
            group.add_member(kp, &mut OsRng)?
        };
        // Le commit part vers les membres actuels (le nouveau l'apprend par
        // le welcome, qui porte l'état post-commit), le welcome au seul
        // nouveau membre.
        let mut envelopes = self.mls_fanout_except(group_id, &commit, &[new_identity], now)?;
        envelopes.push(self.encrypt_to(&new_identity, &welcome, now)?);
        Ok(envelopes)
    }

    /// Renouvelle ses propres clés dans le groupe (forward secrecy) :
    /// le commit part vers tous les membres.
    pub fn mls_self_update(
        &mut self,
        group_id: &[u8; 32],
        now: u64,
    ) -> Result<Vec<Envelope>, EngineError> {
        let commit = {
            let group = self.mls_groups.get_mut(group_id).ok_or(EngineError::UnknownGroup)?;
            group.self_update(&mut OsRng)?
        };
        self.mls_fanout_except(group_id, &commit, &[], now)
    }

    /// Retire un membre par son identité : le commit part vers les membres
    /// restants. Le retiré ne peut pas décrypter le nouveau chemin (v0 :
    /// son groupe local reste en l'état, il devra être réinvité).
    pub fn mls_remove_member(
        &mut self,
        group_id: &[u8; 32],
        identity: &[u8; 32],
        now: u64,
    ) -> Result<Vec<Envelope>, EngineError> {
        let commit = {
            let group = self.mls_groups.get_mut(group_id).ok_or(EngineError::UnknownGroup)?;
            let leaf = group
                .members()
                .iter()
                .position(|kp| &kp.identity_pk == identity)
                .ok_or(EngineError::MlsUnknownMember)?;
            group.remove_member(leaf, &mut OsRng)?
        };
        self.mls_fanout_except(group_id, &commit, &[], now)
    }

    /// Chiffre un message de groupe (0x23, signé, clé d'époque) et le
    /// diffuse en pairwise vers tous les membres.
    pub fn mls_send(
        &mut self,
        group_id: &[u8; 32],
        text: &[u8],
        now: u64,
    ) -> Result<Vec<Envelope>, EngineError> {
        let frame = {
            let group = self.mls_groups.get_mut(group_id).ok_or(EngineError::UnknownGroup)?;
            group.encrypt(text)?
        };
        self.mls_fanout_except(group_id, &frame, &[], now)
    }

    /// État MLS connu : (identifiant de groupe, époque), trié par groupe.
    pub fn mls_group_ids(&self) -> Vec<([u8; 32], u64)> {
        let mut out: Vec<_> = self.mls_groups.iter().map(|(id, g)| (*id, g.epoch())).collect();
        out.sort_unstable();
        out
    }

    /// Diffuse une trame MLS en pairwise à tous les membres du groupe,
    /// sauf nous-mêmes et les identités listées dans `skip`.
    fn mls_fanout_except(
        &mut self,
        group_id: &[u8; 32],
        frame: &[u8],
        skip: &[[u8; 32]],
        now: u64,
    ) -> Result<Vec<Envelope>, EngineError> {
        let members: Vec<[u8; 32]> = self
            .mls_groups
            .get(group_id)
            .ok_or(EngineError::UnknownGroup)?
            .members()
            .iter()
            .map(|kp| kp.identity_pk)
            .collect();
        let me = self.identity();
        let mut envelopes = Vec::new();
        for member in &members {
            if *member == me || skip.contains(member) {
                continue;
            }
            envelopes.push(self.encrypt_to(member, frame, now)?);
        }
        Ok(envelopes)
    }

    /// Traite une trame MLS décapsulée d'une enveloppe pairwise (routage
    /// appelé par [DringEngine::receive]).
    pub(super) fn handle_mls_frame(
        &mut self,
        frame: &[u8],
        envelope_id: u64,
        created_at: u64,
        now: u64,
    ) -> Result<(), EngineError> {
        match frame.first() {
            Some(&mls_group::WELCOME_TAG) => {
                self.mls_join(frame)?;
                Ok(())
            }
            Some(&mls_group::COMMIT_TAG) => {
                if frame.len() < 42 {
                    return Err(EngineError::Malformed);
                }
                let mut gid = [0u8; 32];
                gid.copy_from_slice(&frame[2..34]);
                // Commit d'un groupe pas encore joint : ignoré sans erreur
                // (le welcome peut arriver après dans l'ordre du transport).
                if let Some(group) = self.mls_groups.get_mut(&gid) {
                    group.apply_commit(frame)?;
                }
                Ok(())
            }
            Some(&mls_group::APP_TAG) => {
                // Trame 0x23 : [tag][gid 32][epoch 8][seq 8][feuille 4],
                // sans octet de suite (cf. MlsGroup::encrypt).
                if frame.len() < 53 {
                    return Err(EngineError::Malformed);
                }
                let mut gid = [0u8; 32];
                gid.copy_from_slice(&frame[1..33]);
                let seq = u64::from_be_bytes(frame[41..49].try_into().expect("8 octets"));
                let (sender, plaintext) = {
                    let group = self.mls_groups.get_mut(&gid).ok_or(EngineError::UnknownGroup)?;
                    let (leaf, plaintext) = group.decrypt(frame)?;
                    let members = group.members();
                    let kp = members.get(leaf).ok_or(EngineError::Malformed)?;
                    (kp.identity_pk, plaintext)
                };
                // Dédup par (groupe, expéditeur, seq) : le rejeu d'une
                // enveloppe ne crée ni doublon ni réusage de nonce AEAD.
                let key = (gid, sender, seq);
                if self.mls_seen.contains(&key) {
                    return Err(EngineError::Duplicate);
                }
                self.mls_seen.insert(key);
                let local = Envelope {
                    id: envelope_id,
                    recipient: self.identity(),
                    sender,
                    ciphertext: plaintext,
                    created_at,
                    expires_at: now + MESSAGE_TTL_SECS,
                };
                self.mailbox
                    .insert(local, now)
                    .map_err(|_| EngineError::Malformed)?;
                Ok(())
            }
            _ => Err(EngineError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trois moteurs reliés deux à deux (contacts réciproques) : la
    /// diffusion MLS pairwise suppose des sessions possibles entre tous.
    fn linked() -> (DringEngine, DringEngine, DringEngine) {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        let mut carol = DringEngine::new();
        alice.add_contact(bob.bundle()).unwrap();
        alice.add_contact(carol.bundle()).unwrap();
        bob.add_contact(alice.bundle()).unwrap();
        bob.add_contact(carol.bundle()).unwrap();
        carol.add_contact(alice.bundle()).unwrap();
        carol.add_contact(bob.bundle()).unwrap();
        (alice, bob, carol)
    }

    /// Remet chaque enveloppe au moteur correspondant au destinataire.
    fn deliver(envelopes: &[Envelope], engines: &mut [&mut DringEngine], now: u64) {
        for env in envelopes {
            for engine in engines.iter_mut() {
                if engine.identity() == env.recipient {
                    engine.receive(env, now).unwrap();
                    break;
                }
            }
        }
    }

    #[test]
    fn mls_group_roundtrip() {
        let (mut alice, mut bob, mut carol) = linked();
        let bob_kp = bob.mls_key_package();
        let carol_kp = carol.mls_key_package();
        let created = alice.mls_create_group(&[bob_kp, carol_kp]).unwrap();
        let gid = created.group_id;
        // Welcomes en pairwise : le receive du destinataire déclenche le join.
        let welcomes: Vec<Envelope> = created
            .welcomes
            .iter()
            .map(|(identity, welcome)| alice.encrypt_to(identity, welcome, 1000).unwrap())
            .collect();
        assert_eq!(welcomes.len(), 2);
        deliver(&welcomes, &mut [&mut alice, &mut bob, &mut carol], 1000);
        assert_eq!(bob.mls_group_ids(), vec![(gid, 1)]);
        assert_eq!(carol.mls_group_ids(), vec![(gid, 1)]);
        // Message du fondateur : les deux invités le lisent, avec la bonne
        // identité MLS d'expéditeur.
        let first = alice.mls_send(&gid, b"salut a tous", 1001).unwrap();
        assert_eq!(first.len(), 2);
        deliver(&first, &mut [&mut alice, &mut bob, &mut carol], 1001);
        assert_eq!(bob.pending_messages(1001)[0].ciphertext, b"salut a tous");
        assert_eq!(bob.pending_messages(1001)[0].sender, alice.identity());
        assert_eq!(carol.pending_messages(1001)[0].ciphertext, b"salut a tous");
        // Bob se renouvelle : le commit passe, le message suivant est
        // lisible a la nouvelle epoque par Alice et Carol. Bundles
        // rafraîchis avant l'envoi : l'OPK enregistrée pour Carol a pu être
        // consommée par le SessionRequest d'Alice (une OPK, une fois).
        bob.add_contact(alice.bundle()).unwrap();
        bob.add_contact(carol.bundle()).unwrap();
        let commits = bob.mls_self_update(&gid, 1002).unwrap();
        assert_eq!(commits.len(), 2);
        deliver(&commits, &mut [&mut alice, &mut bob, &mut carol], 1002);
        let envs = bob.mls_send(&gid, b"apres update", 1003).unwrap();
        deliver(&envs, &mut [&mut alice, &mut bob, &mut carol], 1003);
        assert_eq!(alice.pending_messages(1003).last().unwrap().ciphertext, b"apres update");
        assert_eq!(carol.pending_messages(1003).last().unwrap().ciphertext, b"apres update");
        // Dedup : rejouer un message deja recu est refuse. Le ratchet
        // pairwise coupe le rejeu en amont (cle de message deja depensee) ;
        // la dedup MLS (groupe, expéditeur, seq) reste la seconde barriere
        // au niveau trame.
        assert!(bob.receive(&first[0], 1004).is_err());
    }

    #[test]
    fn mls_add_member_commit_and_send() {
        let (mut alice, mut bob, mut carol) = linked();
        let mut dave = DringEngine::new();
        // Dave aura besoin de sessions pairwise pour emettre a son tour.
        alice.add_contact(dave.bundle()).unwrap();
        dave.add_contact(alice.bundle()).unwrap();
        bob.add_contact(dave.bundle()).unwrap();
        dave.add_contact(bob.bundle()).unwrap();
        let created = alice.mls_create_group(&[bob.mls_key_package()]).unwrap();
        let gid = created.group_id;
        let welcomes: Vec<Envelope> = created
            .welcomes
            .iter()
            .map(|(identity, welcome)| alice.encrypt_to(identity, welcome, 1000).unwrap())
            .collect();
        deliver(&welcomes, &mut [&mut alice, &mut bob, &mut carol, &mut dave], 1000);
        // Dave rejoint : commit vers Bob, welcome vers Dave.
        let envs = alice.mls_add_member(&gid, &dave.mls_key_package(), 1001).unwrap();
        assert_eq!(envs.len(), 2);
        deliver(&envs, &mut [&mut alice, &mut bob, &mut carol, &mut dave], 1001);
        // Message du fondateur : Bob et Dave le lisent, Carol pas concernee.
        let envs = alice.mls_send(&gid, b"bienvenue dave", 1002).unwrap();
        assert_eq!(envs.len(), 2);
        deliver(&envs, &mut [&mut alice, &mut bob, &mut carol, &mut dave], 1002);
        assert_eq!(bob.pending_messages(1002)[0].ciphertext, b"bienvenue dave");
        assert_eq!(dave.pending_messages(1002)[0].ciphertext, b"bienvenue dave");
        assert!(carol.pending_messages(1002).is_empty());
        // Dave repond : il part de bundles rafraîchis, ceux enregistrés a
        // l'annonce ont pu voir leurs OPK consommées par les SessionRequest
        // d'Alice (une OPK, une fois). Bob lit le message qui suit.
        dave.add_contact(alice.bundle()).unwrap();
        dave.add_contact(bob.bundle()).unwrap();
        let envs = dave.mls_send(&gid, b"merci", 1003).unwrap();
        deliver(&envs, &mut [&mut alice, &mut bob, &mut carol, &mut dave], 1003);
        assert_eq!(bob.pending_messages(1003).last().unwrap().ciphertext, b"merci");
    }

    #[test]
    fn mls_rejects_unknown_group_frames() {
        let (mut alice, mut bob, _carol) = linked();
        // Un 0x23 pour un groupe inconnu est refuse net.
        // 0x23 : [tag][gid 32][epoch 8][seq 8][feuille 4] (53 octets min).
        let mut frame = vec![mls_group::APP_TAG];
        frame.extend_from_slice(&[7u8; 32]);
        frame.extend_from_slice(&[0u8; 20]);
        assert!(matches!(
            bob.handle_mls_frame(&frame, 1, 1000, 1000),
            Err(EngineError::UnknownGroup)
        ));
        // Un commit pour un groupe inconnu est ignore sans erreur.
        let mut commit = vec![mls_group::COMMIT_TAG, mls_group::SUITE_CLASSIC];
        commit.extend_from_slice(&[7u8; 32]);
        commit.extend_from_slice(&[0u8; 40]);
        assert!(bob.handle_mls_frame(&commit, 2, 1000, 1000).is_ok());
        let _ = alice;
    }
}
