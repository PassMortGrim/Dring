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
// Fondations MLS (RFC 9420) : arbre, HPKE mode base, secrets d'époque.
pub mod mls;
// Client MLS v1 : groupes (KeyPackages signés, commits, welcomes).
pub mod mls_group;
pub mod sync;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod relay;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod transport;

// Session Noise XX découplée du transport : compilable pour WASM
// (feature "noise"), l'hôte porte les octets du handshake.
#[cfg(feature = "noise")]
pub mod noise_session;

// Transports radio sans Internet : BLE GATT (couche protocole, MTU négocié,
// adaptateur natif btleplug sous feature "ble"), passerelle LoRa (COBS +
// fragmentation mesh) et passerelle Meshtastic (protobuf ToRadio/FromRadio
// encodé à la main, module meshtastic).
pub mod ble;
pub mod meshtastic;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod lora;

// Couche P2P v2 : enveloppe gossip (tag 0x30, pure, toujours compilée) et
// intégration libp2p (feature "libp2p" : swarm TCP/Noise/Yamux + gossipsub
// + mDNS avec dial automatique + kademlia v0).
pub mod p2p;