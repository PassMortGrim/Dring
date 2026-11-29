//! Binding WASM du moteur Dring pour le client web.
//!
//! Compilation :
//!   wasm-pack build core/wasm --target web --out-dir ../../clients/web/src/lib/wasm
//!
//! L'API expose le moteur (identités, contacts, ratchet, files) en JSON/hex
//! simple, consommable depuis TypeScript sans dépendance lourde. Les
//! transports restent côté hôte (WebSocket, WebRTC) : le chiffrement de
//! bout en bout vient toujours de dring-core.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use dring_core::engine::{DringEngine, IdentityBundle};
use dring_core::sync::envelope::Envelope;
use serde_json::json;
use wasm_bindgen::prelude::*;

static ENGINES: Mutex<HashMap<u32, DringEngine>> = Mutex::new(HashMap::new());
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

fn with_engine<T>(
    handle: u32,
    f: impl FnOnce(&mut DringEngine) -> Result<T, JsError>,
) -> Result<T, JsError> {
    let mut engines = ENGINES.lock().map_err(|_| JsError::new("moteurs corrompus"))?;
    let engine = engines
        .get_mut(&handle)
        .ok_or_else(|| JsError::new("handle de moteur inconnu"))?;
    f(engine)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, JsError> {
    if s.len() % 2 != 0 {
        return Err(JsError::new("chaîne hexadécimale de longueur impaire"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| JsError::new("hexadécimal invalide")))
        .collect()
}

fn unhex32(s: &str) -> Result<[u8; 32], JsError> {
    unhex(s)?
        .try_into()
        .map_err(|_| JsError::new("32 octets attendus"))
}

fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Crée un moteur ; renvoie { handle, identity, dhStatic, signature }.
#[wasm_bindgen]
pub fn engine_create() -> String {
    let engine = DringEngine::new();
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
    let bundle = engine.bundle();
    ENGINES.lock().expect("moteurs").insert(handle, engine);
    json!({
        "handle": handle,
        "identity": hex(&bundle.identity),
        "dhStatic": hex(&bundle.dh_static),
        "signature": hex(&bundle.signature),
    })
    .to_string()
}

/// Bundle public du moteur (à partager par QR code ou lien).
#[wasm_bindgen]
pub fn engine_bundle(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| {
        let bundle = e.bundle();
        Ok(json!({
            "identity": hex(&bundle.identity),
            "dhStatic": hex(&bundle.dh_static),
            "signature": hex(&bundle.signature),
        })
        .to_string())
    })
}

/// Identité locale (hex).
#[wasm_bindgen]
pub fn engine_identity(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| Ok(hex(&e.identity())))
}

/// Ajoute un contact après vérification de son bundle signé.
#[wasm_bindgen]
pub fn engine_add_contact(
    handle: u32,
    identity: String,
    dh_static: String,
    signature: String,
) -> Result<(), JsError> {
    let bundle = IdentityBundle {
        identity: unhex32(&identity)?,
        dh_static: unhex32(&dh_static)?,
        signature: unhex(&signature)?
            .try_into()
            .map_err(|_| JsError::new("signature : 64 octets attendus"))?,
    };
    with_engine(handle, |e| {
        e.add_contact(bundle)
            .map(|_| ())
            .map_err(|err| JsError::new(&err.to_string()))
    })
}

/// Chiffre un message et le met en file ; renvoie l'enveloppe (hex) à transmettre.
#[wasm_bindgen]
pub fn engine_send(handle: u32, peer: String, plaintext: String, now: Option<u64>) -> Result<String, JsError> {
    let peer = unhex32(&peer)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let envelope = e
            .send(&peer, plaintext.as_bytes(), now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(hex(&envelope.to_bytes()))
    })
}

/// Traite une enveloppe reçue (établissement de session ou Data).
#[wasm_bindgen]
pub fn engine_receive(handle: u32, envelope_hex: String, now: Option<u64>) -> Result<(), JsError> {
    let bytes = unhex(&envelope_hex)?;
    let envelope = Envelope::from_bytes(&bytes).map_err(|err| JsError::new(&err.to_string()))?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        e.receive(&envelope, now)
            .map_err(|err| JsError::new(&err.to_string()))
    })
}

/// Messages déchiffrés en attente : [{ id, sender, text }].
#[wasm_bindgen]
pub fn engine_pending(handle: u32, now: Option<u64>) -> Result<String, JsError> {
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let messages: Vec<_> = e
            .pending_messages(now)
            .into_iter()
            .map(|msg| {
                json!({
                    "id": msg.id,
                    "sender": hex(&msg.sender),
                    "text": String::from_utf8_lossy(&msg.ciphertext),
                })
            })
            .collect();
        Ok(json!(messages).to_string())
    })
}

/// Accusé de lecture applicatif.
#[wasm_bindgen]
pub fn engine_ack(handle: u32, id: u64) -> bool {
    with_engine(handle, |e| Ok(e.acknowledge(id))).unwrap_or(false)
}

/// Enveloppes dont l'envoi est dû (à passer au transport choisi).
#[wasm_bindgen]
pub fn engine_due(handle: u32, now: Option<u64>) -> Result<String, JsError> {
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let due: Vec<String> = e
            .transmissions_due(now)
            .iter()
            .map(|envelope| hex(&envelope.to_bytes()))
            .collect();
        Ok(json!(due).to_string())
    })
}

#[wasm_bindgen]
pub fn engine_mark_sent(handle: u32, id: u64) -> bool {
    with_engine(handle, |e| Ok(e.mark_sent(id))).unwrap_or(false)
}

#[wasm_bindgen]
pub fn engine_mark_failed(handle: u32, id: u64) -> bool {
    with_engine(handle, |e| {
        e.mark_failed(id, now_secs());
        Ok(true)
    })
    .unwrap_or(false)
}
