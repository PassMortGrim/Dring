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
use std::sync::{LazyLock, Mutex};

use dring_core::crypto::keys;
use dring_core::crypto::prekeys;
use dring_core::engine::groups;
use dring_core::engine::{DringEngine, IdentityBundle};
use dring_core::noise_session::{NoiseHandshake, NoiseSession};
use dring_core::sync::envelope::Envelope;
use serde_json::json;
use wasm_bindgen::prelude::*;

static ENGINES: LazyLock<Mutex<HashMap<u32, DringEngine>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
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

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 standard avec padding (encodage seul : le client web décode).
fn b64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64_ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHABET[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Bundle public sérialisé (X3DH hybride : Signed PreKey + clé KEM
/// + One-Time PreKey + clé ML-DSA et signatures hybrides).
fn bundle_to_json(bundle: &IdentityBundle) -> serde_json::Value {
    json!({
        "identity": hex(&bundle.identity),
        "dhStatic": hex(&bundle.dh_static),
        "signature": hex(&bundle.signature),
        "signedPrekey": hex(&bundle.signed_prekey),
        "signedPrekeySignature": hex(&bundle.signed_prekey_signature),
        "oneTimePrekey": bundle.one_time_prekey.map(|(k, _)| hex(&k)),
        // Identifiant en chaîne décimale : un u64 peut dépasser 2^53.
        "oneTimePrekeyId": bundle.one_time_prekey.map(|(_, id)| id.to_string()),
        // Clé KEM de la Signed PreKey (PQXDH, dring:v3).
        "kemSpk": bundle.kem_spk.map(|k| hex(&k)),
        // Clé ML-DSA et signatures hybrides (dring:v4).
        "mldsaPk": bundle.mldsa_pk.map(|k| hex(&k)),
        "mldsaSignature": bundle.mldsa_signature.map(|s| hex(&s)),
        "mldsaSpkSignature": bundle.mldsa_spk_signature.map(|s| hex(&s)),
    })
}

/// Crée un moteur ; renvoie { handle, identity, dhStatic, signature }.
#[wasm_bindgen]
pub fn engine_create() -> String {
    let engine = DringEngine::new();
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
    let bundle = engine.bundle();
    ENGINES.lock().expect("moteurs").insert(handle, engine);
    let mut value = bundle_to_json(&bundle);
    value["handle"] = json!(handle);
    value.to_string()
}

/// Bundle public du moteur (à partager par QR code ou lien).
#[wasm_bindgen]
pub fn engine_bundle(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| Ok(bundle_to_json(&e.bundle()).to_string()))
}

/// Identité locale (hex).
#[wasm_bindgen]
pub fn engine_identity(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| Ok(hex(&e.identity())))
}

/// Restaure un moteur depuis des clés persistées (IndexedDB côté client) ;
/// renvoie le même JSON que engine_create.
#[wasm_bindgen]
pub fn engine_restore(identity_secret: String, dh_secret: String) -> Result<String, JsError> {
    let identity_secret = unhex32(&identity_secret)?;
    let dh_secret = unhex32(&dh_secret)?;
    let engine = DringEngine::from_keys(identity_secret, dh_secret);
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
    let bundle = engine.bundle();
    ENGINES.lock().expect("moteurs").insert(handle, engine);
    let mut value = bundle_to_json(&bundle);
    value["handle"] = json!(handle);
    Ok(value.to_string())
}

/// Clé privée d'identité Ed25519 (hex) : à persister côté client uniquement,
/// jamais transmise au serveur.
#[wasm_bindgen]
pub fn engine_identity_secret(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| Ok(hex(&e.identity_secret_bytes())))
}

/// Clé privée X25519 statique (hex) : à persister côté client uniquement.
#[wasm_bindgen]
pub fn engine_dh_secret(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| Ok(hex(&e.dh_secret_bytes())))
}

/// État complet du moteur (hex) : identités, prekeys, sessions, contacts,
/// groupes. À persister tel quel côté hôte (IndexedDB) et à recharger via
/// engine_restore_snapshot : prekeys et sessions survivent au rechargement.
#[wasm_bindgen]
pub fn engine_snapshot(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| Ok(hex(&e.snapshot_json())))
}

/// Restaure un moteur depuis un état complet engine_snapshot ; renvoie le
/// même JSON que engine_create (bundle IDENTIQUE : plus de ré-échange).
#[wasm_bindgen]
pub fn engine_restore_snapshot(snapshot_hex: String) -> Result<String, JsError> {
    let bytes = unhex(&snapshot_hex)?;
    let engine =
        DringEngine::from_snapshot_json(&bytes).map_err(|e| JsError::new(&e.to_string()))?;
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
    let bundle = engine.bundle();
    ENGINES.lock().expect("moteurs").insert(handle, engine);
    let mut value = bundle_to_json(&bundle);
    value["handle"] = json!(handle);
    Ok(value.to_string())
}

/// Ajoute un contact après vérification de son bundle signé.
#[wasm_bindgen]
pub fn engine_add_contact(
    handle: u32,
    identity: String,
    dh_static: String,
    signature: String,
    signed_prekey: Option<String>,
    signed_prekey_signature: Option<String>,
    one_time_prekey: Option<String>,
    one_time_prekey_id: Option<String>,
    kem_spk: Option<String>,
    mldsa_pk: Option<String>,
    mldsa_signature: Option<String>,
    mldsa_spk_signature: Option<String>,
) -> Result<(), JsError> {
    let signature = unhex(&signature)?
        .try_into()
        .map_err(|_| JsError::new("signature : 64 octets attendus"))?;
    let (spk, spk_sig) = match (signed_prekey, signed_prekey_signature) {
        (Some(spk), Some(sig)) => (
            unhex32(&spk)?,
            unhex(&sig)?
                .try_into()
                .map_err(|_| JsError::new("signature du Signed PreKey : 64 octets attendus"))?,
        ),
        // Ancien bundle v1 (sans prekeys) : X3DH complet exige un Signed
        // PreKey, le contact doit re-partager son bundle dring:v2.
        (None, None) => {
            return Err(JsError::new("bundle sans Signed PreKey : format dring:v2 requis"))
        }
        _ => return Err(JsError::new("Signed PreKey incomplet")),
    };
    let one_time = match (one_time_prekey, one_time_prekey_id) {
        (Some(key), Some(id)) => {
            let id = u64::from_str_radix(id.trim(), 10)
                .map_err(|_| JsError::new("identifiant de One-Time PreKey invalide"))?;
            Some((unhex32(&key)?, id))
        }
        (None, None) => None,
        _ => return Err(JsError::new("One-Time PreKey incomplète")),
    };
    // Clé KEM du bundle (dring:v3, PQXDH) : optionnelle, un bundle
    // classique reste accepté (session X3DH sans ML-KEM).
    let kem = kem_spk
        .map(|s| {
            unhex(&s)?
                .try_into()
                .map_err(|_| JsError::new(&format!("clé KEM : {} octets attendus", prekeys::KEM_PK_BYTES)))
        })
        .transpose()?;
    // Clé et signatures ML-DSA (signatures hybrides, dring:v4) :
    // optionnelles, le moteur exige les 2 signatures quand la clé est
    // annoncée.
    let mldsa_pk = mldsa_pk
        .map(|s| {
            unhex(&s)?
                .try_into()
                .map_err(|_| JsError::new(&format!("clé ML-DSA : {} octets attendus", prekeys::MLDSA_PK_BYTES)))
        })
        .transpose()?;
    let mldsa_sig = mldsa_signature
        .map(|s| {
            unhex(&s)?
                .try_into()
                .map_err(|_| JsError::new(&format!("signature ML-DSA : {} octets attendus", prekeys::MLDSA_SIG_BYTES)))
        })
        .transpose()?;
    let mldsa_spk_sig = mldsa_spk_signature
        .map(|s| {
            unhex(&s)?
                .try_into()
                .map_err(|_| JsError::new(&format!("signature ML-DSA de la SPK : {} octets attendus", prekeys::MLDSA_SIG_BYTES)))
        })
        .transpose()?;
    let bundle = IdentityBundle {
        identity: unhex32(&identity)?,
        dh_static: unhex32(&dh_static)?,
        signature,
        signed_prekey: spk,
        signed_prekey_signature: spk_sig,
        kem_spk: kem,
        mldsa_pk,
        mldsa_signature: mldsa_sig,
        mldsa_spk_signature: mldsa_spk_sig,
        one_time_prekey: one_time,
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

/// Messages déchiffrés en attente : [{ id, sender, text, group? }] —
/// le champ group porte le message de groupe décodé (fan-out pairwise).
#[wasm_bindgen]
pub fn engine_pending(handle: u32, now: Option<u64>) -> Result<String, JsError> {
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let messages: Vec<_> = e
            .pending_messages(now)
            .into_iter()
            .map(|msg| {
                // Payload de groupe (fan-out pairwise) : décodé ici pour que
                // le client n'ait pas à manipuler le format binaire.
                if msg.ciphertext.first() == Some(&groups::GROUP_TAG) {
                    if let Ok(view) = groups::decode(&msg.ciphertext) {
                        let members: Vec<String> = view.members.iter().map(|m| hex(m)).collect();
                        return json!({
                            "id": msg.id,
                            "sender": hex(&msg.sender),
                            "text": String::from_utf8_lossy(&view.text),
                            "group": {
                                "groupId": hex(&view.group_id),
                                "seq": view.seq,
                                "name": view.name,
                                "members": members,
                            },
                        });
                    }
                }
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

// ---------------------------------------------------------------------------
// Groupes : fan-out pairwise (v0, cf. core/src/engine/groups.rs).
// ---------------------------------------------------------------------------

/// Crée un groupe local ; renvoie { groupId }. `members` est un tableau JSON
/// d'identités hexadécimales (contacts existants) : le créateur est ajouté
/// automatiquement par le moteur.
#[wasm_bindgen]
pub fn engine_create_group(handle: u32, name: String, members: String) -> Result<String, JsError> {
    let parsed: Vec<String> =
        serde_json::from_str(&members).map_err(|_| JsError::new("tableau JSON d'identités attendu"))?;
    let members: Vec<[u8; 32]> = parsed
        .iter()
        .map(|m| unhex32(m))
        .collect::<Result<Vec<_>, _>>()?;
    with_engine(handle, |e| {
        let id = e
            .create_group(&name, &members)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(json!({ "groupId": hex(&id) }).to_string())
    })
}

/// Réenregistre un groupe connu (restauration client : l'état groupes du
/// moteur est en mémoire volatile). Mêmes membres que la vue locale.
#[wasm_bindgen]
pub fn engine_restore_group(handle: u32, group_id: String, name: String, members: String) -> Result<(), JsError> {
    let group_id = unhex32(&group_id)?;
    let parsed: Vec<String> =
        serde_json::from_str(&members).map_err(|_| JsError::new("tableau JSON d'identités attendu"))?;
    let members: Vec<[u8; 32]> = parsed
        .iter()
        .map(|m| unhex32(m))
        .collect::<Result<Vec<_>, _>>()?;
    with_engine(handle, |e| {
        e.restore_group(group_id, name, members);
        Ok(())
    })
}

/// Groupes connus, triés par nom : [{ id, name, members }].
#[wasm_bindgen]
pub fn engine_groups(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| {
        let list: Vec<_> = e
            .groups()
            .into_iter()
            .map(|(id, name, members)| {
                let hex_members: Vec<String> = members.iter().map(|m| hex(m)).collect();
                json!({
                    "id": hex(&id),
                    "name": name,
                    "members": hex_members,
                })
            })
            .collect();
        Ok(json!(list).to_string())
    })
}

/// Chiffre un message de groupe pour chaque membre (fan-out pairwise) ;
/// renvoie les enveloppes (tableau JSON d'hex). Elles sont aussi en file
/// d'envoi (due) pour le transport choisi.
#[wasm_bindgen]
pub fn engine_send_group(handle: u32, group_id: String, text: String, now: Option<u64>) -> Result<String, JsError> {
    let group_id = unhex32(&group_id)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let envelopes = e
            .send_group(&group_id, text.as_bytes(), now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        let hexes: Vec<String> = envelopes.iter().map(|envelope| hex(&envelope.to_bytes())).collect();
        Ok(json!(hexes).to_string())
    })
}

fn hex_envelopes(envelopes: &[Envelope]) -> Vec<String> {
    envelopes.iter().map(|envelope| hex(&envelope.to_bytes())).collect()
}

// ---------------------------------------------------------------------------
// Groupes MLS (engine/mls.rs) : KeyPackages, welcomes, commits, messages.
// ---------------------------------------------------------------------------

/// KeyPackage MLS encodé de ce moteur (hex), à remettre à un fondateur.
#[wasm_bindgen]
pub fn engine_mls_key_package(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| Ok(hex(&e.mls_key_package())))
}

/// Crée un groupe MLS dont ce moteur est le fondateur : `member_packages`
/// est un tableau JSON de KeyPackages hex (un par invité). Renvoie
/// { groupId, welcomes: [{ to, welcome }] } ; les welcomes partent en
/// pairwise (le receive du destinataire déclenche le join).
#[wasm_bindgen]
pub fn engine_mls_create_group(handle: u32, member_packages: String) -> Result<String, JsError> {
    let parsed: Vec<String> = serde_json::from_str(&member_packages)
        .map_err(|_| JsError::new("tableau JSON de KeyPackages hex attendu"))?;
    let packages: Vec<Vec<u8>> = parsed.iter().map(|p| unhex(p)).collect::<Result<Vec<_>, _>>()?;
    with_engine(handle, |e| {
        let created = e
            .mls_create_group(&packages)
            .map_err(|err| JsError::new(&err.to_string()))?;
        let welcomes: Vec<_> = created
            .welcomes
            .iter()
            .map(|(to, welcome)| json!({ "to": hex(to), "welcome": hex(welcome) }))
            .collect();
        Ok(json!({ "groupId": hex(&created.group_id), "welcomes": welcomes }).to_string())
    })
}

/// Rejoint un groupe MLS à partir d'un welcome (hex) reçu hors flux ;
/// le receive le fait déjà automatiquement.
#[wasm_bindgen]
pub fn engine_mls_join(handle: u32, welcome: String) -> Result<String, JsError> {
    let welcome = unhex(&welcome)?;
    with_engine(handle, |e| {
        let id = e
            .mls_join(&welcome)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(json!({ "groupId": hex(&id) }).to_string())
    })
}

/// Ajoute un membre (KeyPackage hex) : commit vers les membres actuels,
/// welcome vers le nouveau. Renvoie les enveloppes (tableau d'hex), déjà
/// en file d'envoi (due).
#[wasm_bindgen]
pub fn engine_mls_add_member(
    handle: u32,
    group_id: String,
    package: String,
    now: Option<u64>,
) -> Result<String, JsError> {
    let group_id = unhex32(&group_id)?;
    let package = unhex(&package)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let envelopes = e
            .mls_add_member(&group_id, &package, now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(json!(hex_envelopes(&envelopes)).to_string())
    })
}

/// Renouvelle ses clés dans le groupe : commit vers tous les membres.
#[wasm_bindgen]
pub fn engine_mls_self_update(handle: u32, group_id: String, now: Option<u64>) -> Result<String, JsError> {
    let group_id = unhex32(&group_id)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let envelopes = e
            .mls_self_update(&group_id, now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(json!(hex_envelopes(&envelopes)).to_string())
    })
}

/// Retire un membre par son identité (hex) : commit vers les restants.
#[wasm_bindgen]
pub fn engine_mls_remove_member(
    handle: u32,
    group_id: String,
    identity: String,
    now: Option<u64>,
) -> Result<String, JsError> {
    let group_id = unhex32(&group_id)?;
    let identity = unhex32(&identity)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let envelopes = e
            .mls_remove_member(&group_id, &identity, now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(json!(hex_envelopes(&envelopes)).to_string())
    })
}

/// Chiffre un message de groupe (0x23) et le diffuse pairwise ; renvoie
/// les enveloppes (tableau d'hex), déjà en file d'envoi (due).
#[wasm_bindgen]
pub fn engine_mls_send(handle: u32, group_id: String, text: String, now: Option<u64>) -> Result<String, JsError> {
    let group_id = unhex32(&group_id)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let envelopes = e
            .mls_send(&group_id, text.as_bytes(), now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(json!(hex_envelopes(&envelopes)).to_string())
    })
}

/// Groupes MLS connus : [{ groupId, epoch }], trié par groupe.
#[wasm_bindgen]
pub fn engine_mls_groups(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| {
        let groups: Vec<_> = e
            .mls_group_ids()
            .into_iter()
            .map(|(id, epoch)| json!({ "groupId": hex(&id), "epoch": epoch }))
            .collect();
        Ok(json!(groups).to_string())
    })
}

/// Chiffre une trame brute (MLS hors flux : welcome d'invitation...) pour
/// un contact ; renvoie l'enveloppe (hex), déjà en file d'envoi (due).
#[wasm_bindgen]
pub fn engine_send_frame(handle: u32, peer: String, frame_hex: String, now: Option<u64>) -> Result<String, JsError> {
    let peer = unhex32(&peer)?;
    let frame = unhex(&frame_hex)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let envelope = e
            .send(&peer, &frame, now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(hex(&envelope.to_bytes()))
    })
}

/// Indique si une session chiffrée est établie avec ce contact.
#[wasm_bindgen]
pub fn engine_has_session(handle: u32, peer: String) -> Result<bool, JsError> {
    let peer = unhex32(&peer)?;
    with_engine(handle, |e| Ok(e.has_session(&peer)))
}

/// Safety number du contact (6 groupes de 5 chiffres) : empreinte des
/// deux identités, à comparer hors bande pour détecter une substitution
/// de clé (MITM).
#[wasm_bindgen]
pub fn engine_safety_number(handle: u32, peer: String) -> Result<String, JsError> {
    let peer = unhex32(&peer)?;
    with_engine(handle, |e| {
        e.safety_number(&peer)
            .map_err(|err| JsError::new(&err.to_string()))
    })
}

// ---------------------------------------------------------------------------
// Fichiers et notes vocales : chunks E2EE pairwise (cf. engine/files.rs).
// ---------------------------------------------------------------------------

/// Envoie un fichier en chunks chiffrés (max 8 Mio, 48 Kio par chunk) ;
/// renvoie { transferId, chunks }. `bytes` est un Uint8Array. Les
/// enveloppes partent via engine_transmissions_due.
#[wasm_bindgen]
pub fn engine_send_file(handle: u32, peer: String, mime: String, name: String, bytes: Vec<u8>, now: Option<u64>) -> Result<String, JsError> {
    let peer = unhex32(&peer)?;
    let now = now.unwrap_or_else(now_secs);
    with_engine(handle, |e| {
        let sent = e
            .send_file(&peer, &mime, &name, &bytes, now)
            .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(json!({ "transferId": hex(&sent.transfer_id), "chunks": sent.chunks }).to_string())
    })
}

/// Fichiers complets reçus (une seule prise) : [{ id, sender, mime, name,
/// data }] — `data` en base64, à convertir en Blob/data URL côté client.
#[wasm_bindgen]
pub fn engine_take_files(handle: u32) -> Result<String, JsError> {
    with_engine(handle, |e| {
        let list: Vec<_> = e
            .take_completed_files()
            .into_iter()
            .map(|file| {
                json!({
                    "id": hex(&file.transfer_id),
                    "sender": hex(&file.sender),
                    "mime": file.mime,
                    "name": file.name,
                    "data": b64(&file.data),
                })
            })
            .collect();
        Ok(json!(list).to_string())
    })
}

// ---------------------------------------------------------------------------
// Canal Noise XX piloté par l'hôte : le client web établit un canal chiffré
// mutuellement authentifié au-dessus de n'importe quel transport message
// (WebRTC DataChannel, WebSocket...). Le handshake et la liaison d'identité
// Ed25519 suivent core/src/noise_session.rs (mêmes paramètres que le canal
// natif de transport/channel.rs).
// ---------------------------------------------------------------------------

static NOISE_HS: LazyLock<Mutex<HashMap<u32, NoiseHandshake>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static NOISE_SESSIONS: LazyLock<Mutex<HashMap<u32, NoiseSession>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_NOISE: AtomicU32 = AtomicU32::new(1);

fn with_noise_hs<T>(
    handle: u32,
    f: impl FnOnce(&mut NoiseHandshake) -> Result<T, JsError>,
) -> Result<T, JsError> {
    let mut hs = NOISE_HS.lock().map_err(|_| JsError::new("handshakes corrompus"))?;
    f(hs.get_mut(&handle).ok_or_else(|| JsError::new("handle de handshake inconnu"))?)
}

fn with_noise_session<T>(
    handle: u32,
    f: impl FnOnce(&mut NoiseSession) -> Result<T, JsError>,
) -> Result<T, JsError> {
    let mut sessions = NOISE_SESSIONS.lock().map_err(|_| JsError::new("sessions corrompues"))?;
    f(sessions.get_mut(&handle).ok_or_else(|| JsError::new("handle de session inconnu"))?)
}

/// Génère une identité de canal : Ed25519 (liaison) + X25519 (statique Noise).
/// L'hôte persiste les secrets s'il veut retrouver le même canal.
#[wasm_bindgen]
pub fn noise_new_identity() -> String {
    let identity = keys::IdentityKeyPair::generate();
    let dh = keys::DhKeyPair::generate();
    json!({
        "identity": hex(&identity.public_bytes()),
        "identitySecret": hex(&identity.secret_bytes()),
        "dhPublic": hex(&dh.public_bytes()),
        "dhSecret": hex(&dh.secret_bytes()),
    })
    .to_string()
}

/// Démarre un handshake Noise XX en tant qu'initiateur ; renvoie un handle.
#[wasm_bindgen]
pub fn noise_initiator(identity_secret: String, dh_secret: String) -> Result<u32, JsError> {
    let identity = keys::IdentityKeyPair::from_secret(unhex32(&identity_secret)?);
    let dh_secret = unhex32(&dh_secret)?;
    let handshake = NoiseHandshake::initiator(identity, dh_secret).map_err(|e| JsError::new(&e.to_string()))?;
    let handle = NEXT_NOISE.fetch_add(1, Ordering::SeqCst);
    NOISE_HS.lock().map_err(|_| JsError::new("handshakes corrompus"))?.insert(handle, handshake);
    Ok(handle)
}

/// Démarre un handshake Noise XX en tant que répondeur ; renvoie un handle.
#[wasm_bindgen]
pub fn noise_responder(identity_secret: String, dh_secret: String) -> Result<u32, JsError> {
    let identity = keys::IdentityKeyPair::from_secret(unhex32(&identity_secret)?);
    let dh_secret = unhex32(&dh_secret)?;
    let handshake = NoiseHandshake::responder(identity, dh_secret).map_err(|e| JsError::new(&e.to_string()))?;
    let handle = NEXT_NOISE.fetch_add(1, Ordering::SeqCst);
    NOISE_HS.lock().map_err(|_| JsError::new("handshakes corrompus"))?.insert(handle, handshake);
    Ok(handle)
}

/// Prochain message de handshake à transmettre, ou null s'il faut lire.
#[wasm_bindgen]
pub fn noise_next_write(handle: u32) -> Result<Option<String>, JsError> {
    with_noise_hs(handle, |hs| {
        Ok(hs.next_write().map_err(|e| JsError::new(&e.to_string()))?.map(|m| hex(&m)))
    })
}

/// Consomme un message de handshake reçu du pair.
#[wasm_bindgen]
pub fn noise_read(handle: u32, message: String) -> Result<(), JsError> {
    let message = unhex(&message)?;
    with_noise_hs(handle, |hs| hs.read(&message).map_err(|e| JsError::new(&e.to_string())))
}

/// true quand les trois messages XX ont circulé.
#[wasm_bindgen]
pub fn noise_finished(handle: u32) -> bool {
    NOISE_HS
        .lock()
        .map(|hs| hs.get(&handle).map(|h| h.finished()).unwrap_or(false))
        .unwrap_or(false)
}

/// Bascule le handshake terminé en session de transport ; renvoie le handle
/// de session. Le handle de handshake est consommé.
#[wasm_bindgen]
pub fn noise_into_session(handle: u32) -> Result<u32, JsError> {
    let handshake = NOISE_HS
        .lock()
        .map_err(|_| JsError::new("handshakes corrompus"))?
        .remove(&handle)
        .ok_or_else(|| JsError::new("handle de handshake inconnu"))?;
    let session = handshake.into_session().map_err(|e| JsError::new(&e.to_string()))?;
    let session_handle = NEXT_NOISE.fetch_add(1, Ordering::SeqCst);
    NOISE_SESSIONS
        .lock()
        .map_err(|_| JsError::new("sessions corrompues"))?
        .insert(session_handle, session);
    Ok(session_handle)
}

/// Chiffre un message vers le pair (mode transport).
#[wasm_bindgen]
pub fn noise_encrypt(handle: u32, plaintext: String) -> Result<String, JsError> {
    with_noise_session(handle, |s| {
        Ok(hex(&s.encrypt(plaintext.as_bytes()).map_err(|e| JsError::new(&e.to_string()))?))
    })
}

/// Déchiffre un message du pair (mode transport).
#[wasm_bindgen]
pub fn noise_decrypt(handle: u32, ciphertext: String) -> Result<String, JsError> {
    let ciphertext = unhex(&ciphertext)?;
    with_noise_session(handle, |s| {
        let plain = s.decrypt(&ciphertext).map_err(|e| JsError::new(&e.to_string()))?;
        String::from_utf8(plain)
            .map(|text| text.trim_end_matches('\0').to_string())
            .map_err(|_| JsError::new("message non textuel"))
    })
}

/// Charge d'identité locale (hex) : à chiffrer puis envoyer dans le canal.
#[wasm_bindgen]
pub fn noise_identity_payload(handle: u32) -> Result<String, JsError> {
    with_noise_session(handle, |s| Ok(hex(&s.identity_payload())))
}

/// Déchiffre et vérifie la charge d'identité du pair ; renvoie son identité
/// Ed25519 (hex). Échoue si la liaison Ed25519 <-> Noise est invalide.
#[wasm_bindgen]
pub fn noise_authenticate(handle: u32, ciphertext: String) -> Result<String, JsError> {
    let ciphertext = unhex(&ciphertext)?;
    with_noise_session(handle, |s| {
        Ok(hex(&s.authenticate(&ciphertext).map_err(|e| JsError::new(&e.to_string()))?))
    })
}

/// Clé statique publique du pair (hex) : à comparer à la clé épinglée
/// du relais (anti-MITM persistant).
#[wasm_bindgen]
pub fn noise_remote_static(handle: u32) -> Result<String, JsError> {
    with_noise_session(handle, |s| Ok(hex(&s.remote_static())))
}

/// Identité Ed25519 du pair (hex), établie par `noise_authenticate`.
#[wasm_bindgen]
pub fn noise_remote_identity(handle: u32) -> Result<String, JsError> {
    with_noise_session(handle, |s| Ok(hex(&s.remote_identity())))
}
