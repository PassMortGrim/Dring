//! dring-core : moteur Rust de Dring.
//!
//! Le moteur centralise tout ce qui est critique pour la sécurité :
//! identités (Ed25519), échange de clés (X25519), chiffrement de session
//! (AES-256-GCM), hachage (SHA-256/HMAC/HKDF), Double Ratchet, la couche
//! transport pluggable (TCP Noise, Tor, P2P local, mesh LoRa), la
//! synchronisation asynchrone (store-and-forward) et l'assemblage complet
//! (DringEngine + protocole de relais).
//!
//! Règle absolue : aucune primitive cryptographique maison. Seules des
//! bibliothèques éprouvées et auditées sont utilisées (RustCrypto, dalek,
//! snow/Noise).

pub mod crypto;
pub mod engine;
pub mod relay;
pub mod sync;
pub mod transport;
