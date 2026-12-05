//! Safety numbers : vérification hors bande des clés d'identité.
//!
//! Empreinte symétrique des identités des deux parties (façon Signal) :
//! SHA-512 itéré 5200 fois sur les deux clés publiques Ed25519 prises en
//! ordre canonique, 30 octets réduits en 6 groupes de 5 chiffres. Les deux
//! utilisateurs comparent le nombre (lecture croisée, QR) : toute
//! substitution de clé (MITM) change l'empreinte, la session est alors à
//! re-vérifier avant tout usage sensible.

use sha2::{Digest, Sha512};

/// Nombre d'itérations du hachage (spéc Signal, section 5.2).
const ITERATIONS: usize = 5200;

/// Nombre de sécurité des deux parties : 6 groupes de 5 chiffres.
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    // Ordre canonique : les deux parties calculent la même empreinte.
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut h: Vec<u8> = {
        let mut hasher = Sha512::new();
        hasher.update(b"dring-safety-v1");
        hasher.update(first);
        hasher.update(second);
        hasher.finalize().to_vec()
    };
    for _ in 1..ITERATIONS {
        let mut hasher = Sha512::new();
        hasher.update(&h);
        h = hasher.finalize().to_vec();
    }
    // 30 premiers octets -> 6 groupes de 5 chiffres.
    let mut out = String::with_capacity(35);
    for (i, chunk) in h[..30].chunks_exact(5).enumerate() {
        let value = u64::from_be_bytes([0, 0, 0, chunk[0], chunk[1], chunk[2], chunk[3], chunk[4]])
            % 100_000;
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{:05}", value));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_and_formatted() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
        let n = safety_number(&a, &b);
        let groups: Vec<&str> = n.split(' ').collect();
        assert_eq!(groups.len(), 6);
        assert!(groups.iter().all(|g| g.len() == 5));
        assert!(n.bytes().all(|b| b.is_ascii_digit() || b == b' '));
    }

    #[test]
    fn differs_for_other_identities() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        assert_ne!(safety_number(&a, &b), safety_number(&a, &c));
        assert_ne!(safety_number(&a, &b), safety_number(&b, &c));
    }
}
