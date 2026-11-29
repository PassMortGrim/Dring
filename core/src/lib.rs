//! dring-core : moteur Rust de Dring.
//!
//! Le moteur centralise tout ce qui est critique pour la sécurité :
//! identités (Ed25519), échange de clés (X25519), chiffrement de session
//! (AES-256-GCM), hachage (SHA-256/HMAC/HKDF), Double Ratchet et la couche
//! transport pluggable (TCP Noise, Tor, P2P local, mesh LoRa).
//!
//! Règle absolue : aucune primitive cryptographique maison. Seules des
//! bibliothèques éprouvées et auditées sont utilisées (RustCrypto, dalek,
//! snow/Noise).

pub mod crypto;
pub mod transport;
