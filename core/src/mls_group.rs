//! Client MLS v1 : groupes avec arbre signé, commits et welcomes.
//!
//! Couche groupe posée sur les fondations de [crate::mls]. Chaque feuille
//! de l'arbre porte un KeyPackage signé Ed25519 (identité + clé HPKE) ;
//! les changements d'époque passent par des commits signés avec un chemin
//! de mise à jour (UpdatePath) chiffré en HPKE vers les copaths, et les
//! nouveaux membres reçoivent un welcome chiffré vers leur KeyPackage.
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

use crate::mls::{
    direct_path, epoch_secrets, hpke_open, hpke_seal, leaf_index, EpochSecrets, MlsError,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::{Hkdf, HkdfExtract};
use rand_core::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const COMMIT_TAG: u8 = 0x21;
const WELCOME_TAG: u8 = 0x22;
const APP_TAG: u8 = 0x23;

const KIND_ADD: u8 = 1;
const KIND_UPDATE: u8 = 2;
const KIND_REMOVE: u8 = 3;

const KP_INFO: &[u8] = b"dring-mls-keypackage-v1";
const PATH_INFO: &[u8] = b"dring-mls-path-v1";
const UPDATE_INFO: &[u8] = b"dring-mls-update-v1";
const WELCOME_INFO: &[u8] = b"dring-mls-welcome-v1";
const NONCE_INFO: &[u8] = b"dring-mls-nonce-v1";

const APP_HEADER_LEN: usize = 1 + 32 + 8 + 8 + 4;
const MAX_CAPACITY: usize = 256;

/// Un ciphertext HPKE par nœud destinataire, pour chaque niveau de chemin.
type PathCiphertexts = Vec<Vec<([u8; 32], Vec<u8>)>>;

/// Erreurs de haut niveau réutilisées depuis [crate::mls::MlsError].

/// KeyPackage signé : identité Ed25519 + clé HPKE X25519 de feuille.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackage {
    /// Clé publique d'identité (Ed25519).
    pub identity_pk: [u8; 32],
    /// Clé publique HPKE de la feuille (X25519).
    pub hpke_pk: [u8; 32],
    /// Signature Ed25519 de l'identité sur identite || hpke.
    pub signature: [u8; 64],
}

impl KeyPackage {
    /// Signe un KeyPackage avec une identité Ed25519.
    pub fn sign(identity_sk: &[u8; 32], hpke_pk: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(identity_sk);
        let identity_pk = sk.verifying_key().to_bytes();
        let mut msg = Vec::with_capacity(KP_INFO.len() + 96);
        msg.extend_from_slice(KP_INFO);
        msg.extend_from_slice(&identity_pk);
        msg.extend_from_slice(&hpke_pk);
        let signature = sk.sign(&msg).to_bytes();
        Self { identity_pk, hpke_pk, signature }
    }

    /// Vérifie la signature du KeyPackage.
    pub fn verify(&self) -> Result<(), MlsError> {
        let vk = VerifyingKey::from_bytes(&self.identity_pk).map_err(|_| MlsError::BadSignature)?;
        let mut msg = Vec::with_capacity(KP_INFO.len() + 96);
        msg.extend_from_slice(KP_INFO);
        msg.extend_from_slice(&self.identity_pk);
        msg.extend_from_slice(&self.hpke_pk);
        vk.verify(&msg, &Signature::from_bytes(&self.signature))
            .map_err(|_| MlsError::BadSignature)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.identity_pk);
        out.extend_from_slice(&self.hpke_pk);
        out.extend_from_slice(&self.signature);
    }

    fn decode(r: &mut Reader) -> Result<Self, MlsError> {
        Ok(Self { identity_pk: r.arr32()?, hpke_pk: r.arr32()?, signature: r.arr64()? })
    }
}

#[derive(Clone)]
enum Node {
    Blank,
    Leaf(KeyPackage),
    Parent([u8; 32]),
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

fn node_pk(tree: &[Node], idx: usize) -> Result<[u8; 32], MlsError> {
    match &tree[idx] {
        Node::Leaf(kp) => Ok(kp.hpke_pk),
        Node::Parent(pk) => Ok(*pk),
        Node::Blank => Err(MlsError::BadBlob),
    }
}

fn hpke_pk_of(sk: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*sk);
    *PublicKey::from(&secret).as_bytes()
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

fn context_of(group_id: [u8; 32], epoch: u64, leaf_count: usize) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(44);
    ctx.extend_from_slice(&group_id);
    ctx.extend_from_slice(&epoch.to_be_bytes());
    ctx.extend_from_slice(&(leaf_count as u32).to_be_bytes());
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
    fn done(&self, total: usize) -> Result<(), MlsError> {
        if self.p == total {
            Ok(())
        } else {
            Err(MlsError::BadBlob)
        }
    }
}

struct Commit {
    group_id: [u8; 32],
    new_epoch: u64,
    committer_leaf: usize,
    kind: ChangeKind,
    target_leaf: usize,
    added_kp: Option<KeyPackage>,
    new_kp: KeyPackage,
    path_pks: Vec<[u8; 32]>,
    cts: PathCiphertexts,
}

impl Commit {
    fn encode(&self, identity_sk: &[u8; 32]) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(COMMIT_TAG);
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
            b.extend_from_slice(pk);
        }
        for level in &self.cts {
            b.extend_from_slice(&(level.len() as u16).to_be_bytes());
            for (enc, ct) in level {
                b.extend_from_slice(enc);
                b.extend_from_slice(&(ct.len() as u16).to_be_bytes());
                b.extend_from_slice(ct);
            }
        }
        let sig = SigningKey::from_bytes(identity_sk).sign(&b).to_bytes();
        b.extend_from_slice(&sig);
        b
    }

    fn decode(blob: &[u8]) -> Result<Commit, MlsError> {
        if blob.len() < 64 + 40 {
            return Err(MlsError::BadBlob);
        }
        let body_len = blob.len() - 64;
        let mut r = Reader::new(&blob[..body_len]);
        if r.u8()? != COMMIT_TAG {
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
            Some(KeyPackage::decode(&mut r)?)
        } else {
            None
        };
        let new_kp = KeyPackage::decode(&mut r)?;
        let n_levels = r.u8()? as usize;
        let mut path_pks = Vec::with_capacity(n_levels);
        for _ in 0..n_levels {
            path_pks.push(r.arr32()?);
        }
        let mut cts = Vec::with_capacity(n_levels);
        for _ in 0..n_levels {
            let n = r.u16()? as usize;
            let mut level = Vec::with_capacity(n);
            for _ in 0..n {
                let enc = r.arr32()?;
                let len = r.u16()? as usize;
                level.push((enc, r.take(len)?.to_vec()));
            }
            cts.push(level);
        }
        r.done(body_len)?;
        Ok(Self {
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
    /// l'état post-commit.
    pub fn new_group(
        group_id: [u8; 32],
        identity_sk: [u8; 32],
        my_leaf: usize,
        members: &[KeyPackage],
        capacity: usize,
        rng: &mut impl RngCore,
    ) -> Result<(MlsGroup, Vec<Vec<u8>>), MlsError> {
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
            kp.verify()?;
        }
        let mut tree = vec![Node::Blank; 2 * capacity - 1];
        for (i, kp) in members.iter().enumerate() {
            tree[leaf_index(i, capacity)?] = Node::Leaf(kp.clone());
        }
        let mut init = [0u8; 32];
        rng.fill_bytes(&mut init);
        let secrets = epoch_secrets(&init, &context_of(group_id, 0, capacity))?;
        let mut group = MlsGroup {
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
                Node::Leaf(kp) => welcomes.push(group.welcome_for(i, kp.hpke_pk, rng)?),
                // Feuille libre (capacité > membres) : rien à accueillir.
                Node::Blank | Node::Parent(_) => {}
            }
        }
        Ok((group, welcomes))
    }

    /// Rejoint le groupe à partir d'un welcome chiffré vers notre
    /// KeyPackage. Le secret de feuille est celui qui a servi à générer
    /// le KeyPackage (clé HPKE de feuille).
    pub fn join(
        welcome: &[u8],
        my_leaf_sk: [u8; 32],
        identity_sk: [u8; 32],
    ) -> Result<MlsGroup, MlsError> {
        let mut r = Reader::new(welcome);
        if r.u8()? != WELCOME_TAG {
            return Err(MlsError::BadBlob);
        }
        let enc = r.arr32()?;
        let len = r.u16()? as usize;
        let ct = r.take(len)?.to_vec();
        r.done(welcome.len())?;
        let payload = hpke_open(&my_leaf_sk, &enc, WELCOME_INFO, b"", &ct)?;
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
                1 => tree.push(Node::Leaf(KeyPackage::decode(&mut p)?)),
                2 => tree.push(Node::Parent(p.arr32()?)),
                _ => return Err(MlsError::BadBlob),
            }
        }
        p.done(payload.len())?;
        let kp = match &tree[leaf_index(my_leaf, leaf_count)?] {
            Node::Leaf(kp) => kp,
            _ => return Err(MlsError::UnknownMember),
        };
        if kp.hpke_pk != hpke_pk_of(&my_leaf_sk) {
            return Err(MlsError::BadSignature);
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
        let secrets = epoch_secrets(&init_secret, &context_of(group_id, epoch, leaf_count))?;
        Ok(MlsGroup {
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
        rng: &mut impl RngCore,
    ) -> Result<(Vec<u8>, Vec<u8>), MlsError> {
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
        let welcome = self.welcome_for(target, kp.hpke_pk, rng)?;
        Ok((commit, welcome))
    }

    /// Retire un membre : la feuille est vidée et le signataire se
    /// renouvelle (nouveau chemin de clés, nouvelle époque).
    pub fn remove_member(
        &mut self,
        leaf: usize,
        rng: &mut impl RngCore,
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
    pub fn self_update(&mut self, rng: &mut impl RngCore) -> Result<Vec<u8>, MlsError> {
        self.issue_update(ChangeKind::Update, self.my_leaf, None, rng)
    }

    /// Applique un commit reçu (vérifié puis intégré à l'état local).
    pub fn apply_commit(&mut self, blob: &[u8]) -> Result<CommitEvent, MlsError> {
        let c = Commit::decode(blob)?;
        if c.group_id != self.group_id {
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
        let vk = VerifyingKey::from_bytes(&old_kp.identity_pk).map_err(|_| MlsError::BadSignature)?;
        let signed_len = blob.len() - 64;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&blob[signed_len..]);
        let sig = Signature::from_bytes(&sig);
        vk.verify(&blob[..signed_len], &sig).map_err(|_| MlsError::BadSignature)?;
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
                let ps_j = match hpke_open(&sk, enc, UPDATE_INFO, &aad, ct) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let mut cur = [0u8; 32];
                cur.copy_from_slice(&ps_j);
                for (j2, &n) in c_nodes.iter().enumerate().skip(j) {
                    if j2 > j {
                        cur = path_expand(&cur);
                    }
                    if hpke_pk_of(&cur) != c.path_pks[j2] {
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
                self.tree[n] = Node::Parent(c.path_pks[j]);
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
        Ok(blob)
    }

    /// Déchiffre un message de groupe. Renvoie (feuille expéditrice, clair).
    pub fn decrypt(&mut self, blob: &[u8]) -> Result<(usize, Vec<u8>), MlsError> {
        if blob.len() < APP_HEADER_LEN + 16 + 64 {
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
        let signed_len = blob.len() - 64;
        let vk = VerifyingKey::from_bytes(&kp.identity_pk).map_err(|_| MlsError::BadSignature)?;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&blob[signed_len..]);
        let sig = Signature::from_bytes(&sig);
        vk.verify(&blob[..signed_len], &sig).map_err(|_| MlsError::BadSignature)?;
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
        (self.tree.len() + 1) / 2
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
        recipient_pk: [u8; 32],
        rng: &mut impl RngCore,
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
                    payload.extend_from_slice(pk);
                }
            }
        }
        let sealed = hpke_seal(&recipient_pk, WELCOME_INFO, b"", &payload, rng)?;
        let mut out = Vec::with_capacity(35 + sealed.ct.len());
        out.push(WELCOME_TAG);
        out.extend_from_slice(&sealed.enc);
        out.extend_from_slice(&(sealed.ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&sealed.ct);
        Ok(out)
    }

    /// Produit un commit (renouvellement de notre chemin de clés) et
    /// l'applique localement.
    fn issue_update(
        &mut self,
        kind: ChangeKind,
        target: usize,
        added_kp: Option<KeyPackage>,
        rng: &mut impl RngCore,
    ) -> Result<Vec<u8>, MlsError> {
        let leaf_count = self.leaf_count();
        let mut ps = [0u8; 32];
        rng.fill_bytes(&mut ps);
        let new_kp = KeyPackage::sign(&self.identity_sk, hpke_pk_of(&ps));
        let mut nodes = vec![leaf_index(self.my_leaf, leaf_count)?];
        nodes.extend(direct_path(self.my_leaf, leaf_count)?);
        let mut secrets = vec![ps];
        let mut pks = vec![new_kp.hpke_pk];
        let mut cur = ps;
        for _ in 1..nodes.len() {
            cur = path_expand(&cur);
            secrets.push(cur);
            pks.push(hpke_pk_of(&cur));
        }
        let new_epoch = self.epoch + 1;
        let mut cts: PathCiphertexts = Vec::with_capacity(nodes.len());
        for (j, &n) in nodes.iter().enumerate() {
            let mut level = Vec::new();
            if let Some(k) = sibling_of(n) {
                for r in resolution(&self.tree, k) {
                    let pk = node_pk(&self.tree, r)?;
                    let aad = level_aad(&self.group_id, new_epoch, j);
                    let sealed = hpke_seal(&pk, UPDATE_INFO, &aad, &secrets[j], rng)?;
                    level.push((sealed.enc, sealed.ct));
                }
            }
            cts.push(level);
        }
        let commit = Commit {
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
            self.tree[nodes[j]] = Node::Parent(c.path_pks[j]);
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
        context_of(self.group_id, self.epoch, self.leaf_count())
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

    #[test]
    fn group_lifecycle() {
        let mut rng = OsRng;
        let (id0, kp0, _) = ident(1);
        let (id1, kp1, sk1) = ident(2);
        let (id2, kp2, sk2) = ident(3);
        let (id3, kp3, sk3) = ident(4);
        let gid = [9u8; 32];

        let (mut g0, welcomes) =
            MlsGroup::new_group(gid, id0, 0, &[kp0, kp1, kp2], 4, &mut rng).unwrap();
        assert_eq!(welcomes.len(), 2);
        let mut g1 = MlsGroup::join(&welcomes[0], sk1, id1).unwrap();
        let mut g2 = MlsGroup::join(&welcomes[1], sk2, id2).unwrap();
        assert_eq!(g0.epoch(), 1);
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
            MlsGroup::new_group([5u8; 32], id0, 0, &[kp0, kp1], 2, &mut rng).unwrap();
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
            MlsGroup::new_group([7u8; 32], id0, 0, &[kp0, kp1.clone()], 4, &mut rng).unwrap();
        assert!(matches!(g.add_member(kp1, &mut rng), Err(MlsError::DuplicateMember)));
        let (_, kp2, _) = ident(3);
        let (_, kp3, _) = ident(4);
        g.add_member(kp2, &mut rng).unwrap();
        assert!(matches!(g.add_member(kp3, &mut rng), Err(MlsError::GroupFull)));
    }
}
