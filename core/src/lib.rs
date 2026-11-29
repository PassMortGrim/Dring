//! dring-core : moteur Rust de Dring.
//!
//! Le moteur centralise tout ce qui est critique pour la sécurité :
//! identités (Ed25519), échange de clés (X25519), chiffrement de session
//! (AES-256-GCM), hachage (SHA-256/HMAC/HKDF), Double Ratchet, la
//! synchronisation asynchrone (store-and-forward) et l'assemblage complet
//! (`DringEngine` + protocole de relais).
//!
//! Deux profils de compilation :
//! - natif (feature `net`) : couche transport complète (TCP Noise, Tor,
//!   découverte LAN, mesh LoRa) et pont relais asynchrone (tokio) ;
//! - WASM (`core/wasm`, client web) : chiffrement et moteur uniquement ;
//!   les transports passent par la plateforme hôte (WebSocket, WebRTC).
//!
//! Règle absolue : aucune primitive cryptographique maison. Seules des
//! bibliothèques éprouvées et auditées sont utilisées (RustCrypto, dalek,
//! snow/Noise).

pub mod crypto;
pub mod engine;
pub mod sync;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod relay;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod transport;

// Session Noise XX découplée du transport : compilable pour WASM
// (feature "noise"), l'hôte porte les octets du handshake.
#[cfg(feature = "noise")]
pub mod noise_session;

// Transports radio sans Internet : BLE GATT (couche protocole, MTU/MTU-3)
// et passerelle LoRa (COBS + fragmentation mesh). Sans dépendance OS :
// les piles natives (btleplug, protobuf Meshtastic) restent des TODO
// plateforme.
pub mod ble;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod lora;
