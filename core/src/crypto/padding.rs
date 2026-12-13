//! Padding des charges utiles avant chiffrement.
//!
//! Le chiffrement ne masque pas la longueur : sans padding, un relais
//! (ou un observateur du réseau) déduit la taille exacte d'un message
//! de la longueur du chiffré. Le padding borne cette fuite à une
//! classe de taille : la charge est complétée au prochain palier
//! (multiples de 64 o jusqu'à 1 Kio, de 256 o jusqu'à 4 Kio, de 1 Kio
//! jusqu'à 16 Kio, puis de 4 Kio).
//!
//! Format : `[longueur utile u32 BE][charge utile][octets nuls]`. Le
//! débourrage est tolérant : une charge qui n'est pas au format passe
//! telle quelle. Les trames internes du moteur commencent par un tag
//! non nul (0x10 groupe, 0x11 fichier, 0x21-0x23 MLS) : lu comme tête
//! d'un u32, ce tag dépasse toute longueur réaliste, aucune confusion
//! possible avec un préfixe de longueur. Limite assumée : une charge
//! composée uniquement d'octets nuls est indistinguable d'un message
//! vide paddé (aucun format interne n'en produit).
//!
//! Les chunks de fichiers (48 Kio) ne sont PAS paddés : gonfler chaque
//! chunk coûterait ~33 % de bande passante sur BLE/LoRa, pour un
//! bénéfice nul (le nombre de chunks révèle déjà la classe de taille
//! du fichier).

/// Taille du préfixe de longueur (u32 BE).
pub const PAD_LEN_BYTES: usize = 4;

/// Longueur paddée : premier palier STRICTEMENT supérieur à la charge
/// (au moins un octet de bourrage, longueur stable par classe).
pub fn padded_len(len: usize) -> usize {
    let target = len.saturating_add(PAD_LEN_BYTES);
    let step: usize = if target <= 1024 {
        64
    } else if target <= 4 * 1024 {
        256
    } else if target <= 16 * 1024 {
        1024
    } else {
        4 * 1024
    };
    (target + 1).div_ceil(step) * step
}

/// Padde une charge : préfixe de longueur puis bourrage nul au palier.
pub fn pad(payload: &[u8]) -> Vec<u8> {
    debug_assert!(payload.len() <= u32::MAX as usize, "charge trop grande pour le préfixe");
    let total = padded_len(payload.len());
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(total, 0);
    out
}

/// Retire le bourrage ; renvoie la charge telle quelle si elle n'est
/// pas au format paddé (tolérant, jamais d'erreur).
pub fn unpad(padded: &[u8]) -> Vec<u8> {
    if padded.len() < PAD_LEN_BYTES + 1 {
        return padded.to_vec();
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let total = match len.checked_add(PAD_LEN_BYTES) {
        Some(t) if t <= padded.len() => t,
        _ => return padded.to_vec(),
    };
    if !padded[total..].iter().all(|&b| b == 0) {
        return padded.to_vec();
    }
    padded[PAD_LEN_BYTES..total].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_sur_les_paliers() {
        for len in [1usize, 60, 63, 64, 100, 1020, 1024, 4095, 4096, 16000, 60000] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251 + 1) as u8).collect();
            let padded = pad(&data);
            assert_eq!(padded.len(), padded_len(len));
            assert!(padded.len() > len + PAD_LEN_BYTES);
            assert_eq!(unpad(&padded), data);
        }
    }

    #[test]
    fn classes_de_taille_masquent_les_differences() {
        // Deux messages de la même classe ont la même longueur paddée.
        assert_eq!(padded_len(1), padded_len(50));
        assert_eq!(padded_len(70), padded_len(100));
        // Et une classe au-dessus est strictement plus longue.
        assert!(padded_len(70) > padded_len(50));
    }

    #[test]
    fn unpad_tolerant_hors_format() {
        // Une charge non paddée (tag interne en tête) repasse telle quelle.
        let chunk: Vec<u8> = vec![0x11, 1, 2, 3, 4, 5];
        assert_eq!(unpad(&chunk), chunk);
        // Trop courte : inchangée.
        assert_eq!(unpad(&[0, 0]), vec![0, 0]);
        // Bourrage non nul : hors format, inchangée. (La charge "abc"
        // occupe les indices 4..7 : l'octet 7 est le premier du bourrage.)
        let mut faux = pad(b"abc");
        faux[7] = 1;
        assert_eq!(unpad(&faux), faux);
    }
}
