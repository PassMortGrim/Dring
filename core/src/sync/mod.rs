//! Synchronisation asynchrone (store-and-forward).
//!
//! Dring est asynchrone par conception : un message part même si le
//! destinataire est hors ligne, et les relais (serveurs auto-hébergés, pairs)
//! ne voient que des enveloppes chiffrées opaques.
//!
//! - `envelope`  : conteneur opaque du message (TTL, sealed sender) ;
//! - `outbox`    : file d'envoi locale (tentatives, backoff, snapshot) ;
//! - `mailbox`   : boîte de réception locale (déduplication, TTL, accusés) ;
//! - `forwarder` : relais store-and-forward (serveurs et pairs).
//!
//! La persistance locale (SQLCipher côté appareils, PostgreSQL côté serveur)
//! se branchera sur les snapshots sérialisables fournis ici.

pub mod envelope;
pub mod forwarder;
pub mod mailbox;
pub mod outbox;

pub use envelope::Envelope;
