//! Groupes (v0) : fan-out pairwise.
//!
//! Pas de clé de groupe : chaque message de groupe est chiffré
//! séparément pour chaque membre avec la session pairwise existante
//! (Double Ratchet établi par X3DH). Le payload interne porte la
//! description du groupe (identifiant, nom, membres) : un membre
//! découvre le groupe et sa composition à la première réception, sans
//! échange supplémentaire.
//!
//! Avant d'initier une session vers un membre (premier message du groupe
//! vers ce pair), le client rafraît le bundle du contact : les One-Time
//! PreKeys sont à usage unique.
//!
//! Limite connue (v0) : coût O(membres) en taille et en envoi ; une
//! encryption de groupe dédiée (Sender Keys, MLS) restera une évolution.
//!
//! Format du payload (dans le chiffrement pairwise, invisible des relais) :
//!   [0x10][group_id 32][seq 8 BE][sender 32][n 1][n × membres 32]
//!        [name_len 2 BE][name UTF-8][text]

use super::EngineError;

/// Marqueur du payload de groupe. Les messages texte simples sont de
/// l'UTF-8 : aucun d'eux ne commence par cet octet de contrôle.
pub const GROUP_TAG: u8 = 0x10;

/// Nombre maximal de membres encodable (champ d'un octet).
pub const MAX_MEMBERS: usize = 255;

/// Résumé d'un groupe : (identifiant, nom, membres triés).
pub type GroupSummary<'a> = ([u8; 32], &'a str, Vec<[u8; 32]>);

/// Vue locale d'un groupe.
#[derive(Clone, Debug)]
pub struct Group {
    pub id: [u8; 32],
    pub name: String,
    /// Membres triés, créateur inclus.
    pub members: Vec<[u8; 32]>,
    /// Prochain numéro de séquence à émettre localement.
    pub next_seq: u64,
}

/// Message de groupe décodé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMessage {
    /// Identifiant du groupe.
    pub group_id: [u8; 32],
    /// Numéro de séquence émis par l'expéditeur dans ce groupe.
    pub seq: u64,
    /// Expéditeur (doit figurer dans `members`).
    pub sender: [u8; 32],
    /// Vue complète des membres, expéditeur inclus.
    pub members: Vec<[u8; 32]>,
    /// Nom du groupe (vue de l'expéditeur).
    pub name: String,
    /// Texte du message.
    pub text: Vec<u8>,
}

/// Sérialise un message de groupe (payload interne au chiffrement
/// pairwise). L'appelant garantit : membres non vides, au plus
/// `MAX_MEMBERS`, expéditeur membre, nom encodable sur 2 octets.
pub fn encode(msg: &GroupMessage) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        76 + msg.members.len() * 32 + msg.name.len() + msg.text.len(),
    );
    out.push(GROUP_TAG);
    out.extend_from_slice(&msg.group_id);
    out.extend_from_slice(&msg.seq.to_be_bytes());
    out.extend_from_slice(&msg.sender);
    out.push(msg.members.len() as u8);
    for member in &msg.members {
        out.extend_from_slice(member);
    }
    let name = msg.name.as_bytes();
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&msg.text);
    out
}

/// Décode et valide un payload de groupe.
pub fn decode(bytes: &[u8]) -> Result<GroupMessage, EngineError> {
    if bytes.first() != Some(&GROUP_TAG) {
        return Err(EngineError::Malformed);
    }
    // 1 + 32 + 8 + 32 + 1 + 2 : en-tête minimal, membres et nom exclus.
    if bytes.len() < 78 {
        return Err(EngineError::Malformed);
    }
    let mut group_id = [0u8; 32];
    group_id.copy_from_slice(&bytes[1..33]);
    let seq = u64::from_be_bytes(bytes[33..41].try_into().expect("8 octets"));
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[41..73]);
    let n = bytes[73] as usize;
    if n == 0 || n > MAX_MEMBERS {
        return Err(EngineError::Malformed);
    }
    let members_end = 74 + n * 32;
    if bytes.len() < members_end + 2 {
        return Err(EngineError::Malformed);
    }
    let mut members = Vec::with_capacity(n);
    for i in 0..n {
        let start = 74 + i * 32;
        let mut member = [0u8; 32];
        member.copy_from_slice(&bytes[start..start + 32]);
        members.push(member);
    }
    let name_len = u16::from_be_bytes(
        bytes[members_end..members_end + 2].try_into().expect("2 octets"),
    ) as usize;
    let name_start = members_end + 2;
    let name_end = name_start.saturating_add(name_len);
    if bytes.len() < name_end {
        return Err(EngineError::Malformed);
    }
    let name = std::str::from_utf8(&bytes[name_start..name_end])
        .map_err(|_| EngineError::Malformed)?;
    if !members.contains(&sender) {
        return Err(EngineError::Authentication);
    }
    Ok(GroupMessage {
        group_id,
        seq,
        sender,
        members,
        name: name.to_string(),
        text: bytes[name_end..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> GroupMessage {
        GroupMessage {
            group_id: [1; 32],
            seq: 7,
            sender: [2; 32],
            members: vec![[2; 32], [3; 32]],
            name: "équipe".into(),
            text: b"salut".to_vec(),
        }
    }

    #[test]
    fn round_trip() {
        let msg = sample();
        assert_eq!(decode(&encode(&msg)).unwrap(), msg);
    }

    #[test]
    fn rejects_absent_sender() {
        let mut msg = sample();
        msg.sender = [9; 32];
        assert!(matches!(
            decode(&encode(&msg)),
            Err(EngineError::Authentication)
        ));
    }

    #[test]
    fn rejects_truncated_and_empty_members() {
        let bytes = encode(&sample());
        // Coupe au milieu des membres et dans l'en-tête : refus. Une coupe
        // dans le texte reste au contraire un message valide (texte court).
        assert!(decode(&bytes[..100]).is_err());
        assert!(decode(&bytes[..74]).is_err());
        let mut msg = sample();
        msg.members.clear();
        assert!(matches!(
            decode(&encode(&msg)),
            Err(EngineError::Malformed)
        ));
    }
}