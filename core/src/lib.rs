//! dring-core : moteur Rust de Dring.
//!
//! Le moteur centralise tout ce qui est critique pour la s\u00e9curit\u00e9 :
//! identit\u00e9s (Ed25519), \u00e9change de cl\u00e9s (X25519), chiffrement de session
//! (AES-256-GCM), hachage (SHA-256/HMAC/HKDF), Double Ratchet, la
//! synchronisation asynchrone (store-and-forward) et l'assemblage complet
//! (\`DringEngine\` + protocole de relais).
//!
//! Deux profils de compilation :
//! - natif (feature \`net\`) : couche transport compl\u00e8te (TCP Noise, Tor,
//!   d\u00e9couverte LAN, mesh LoRa) et pont relais asynchrone (tokio) ;
//! - WASM (\`core/wasm\`, client web) : chiffrement et moteur uniquement ;
//!   les transports passent par la plateforme h\u00f4te (WebSocket, WebRTC).
//!
//! R\u00e8gle absolue : aucune primitive cryptographique maison. Seules des
//! biblioth\u00e8ques \u00e9prouv\u00e9es et auditées sont utilisées (RustCrypto, dalek,
//! snow/Noise).

pub mod crypto;
pub mod engine;
// Fondations MLS (RFC 9420) : arbre, HPKE mode base, secrets d'\u00e9poque.
pub mod mls;
// Client MLS v1 : groupes (KeyPackages sign\u00e9s, commits, welcomes).
pub mod mls_group;
pub mod sync;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod relay;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod transport;

// Session Noise XX d\u00e9coupl\u00e9e du transport : compilable pour WASM
// (feature "noise"), l'h\u00f4te porte les octets du handshake.
#[cfg(feature = "noise")]
pub mod noise_session;

// Transports radio sans Internet : BLE GATT (couche protocole, MTU n\u00e9goci\u00e9,
// adaptateur natif btleplug sous feature "ble"), passerelle LoRa (COBS +
// fragmentation mesh) et passerelle Meshtastic (protobuf ToRadio/FromRadio
// encod\u00e9 \u00e0 la main, module meshtastic).
pub mod ble;
pub mod meshtastic;

#[cfg(all(not(target_arch = "wasm32"), feature = "net"))]
pub mod lora;

// Couche P2P v0 : enveloppe gossip (tag 0x30, pure, toujours compil\u00e9e) et
// int\u00e9gration libp2p (feature "libp2p" : swarm TCP/Noise/Yamux + gossipsub).
pub mod p2p;
