//! Binding natif Android du moteur Dring (UniFFI : Kotlin via JNI).
//!
//! Comme le binding WASM (core/wasm), ce crate ne réimplémente rien :
//! toute la logique (identités Ed25519/X25519, X3DH complet, Double
//! Ratchet, groupes fan-out pairwise, enveloppes opaques) vient de
//! `dring-core`. Le bridge n'expose que des types FFI simples (chaînes
//! hexadécimales, octets bruts, bundle JSON identique au binding web)
//! pour que Kotlin n'ait jamais à manipuler le format binaire.
//!
//! Compilation des .so et génération des bindings Kotlin :
//! cf. core/android/README.md et scripts/android-build.sh (cargo-ndk).
//!
//! Secrets : les clés privées traversent le bridge uniquement pour être
//! persistées par l'application (recommandation : Android Keystore) ;
//! elles ne quittent jamais le terminal.

#[cfg(feature = "p2p")]
pub mod p2p;

#[cfg(feature = "relay")]
pub mod relay;

/// Protocole relais partagé par les transports WebSocket (relay.rs) et
/// QUIC (relay_quic.rs) : trames, événements et parsers.
#[cfg(any(feature = "relay", feature = "relay-quic"))]
pub mod relay_proto;

/// Canal relais QUIC (TLS 1.3 épinglé + Noise XX).
#[cfg(feature = "relay-quic")]
pub mod relay_quic;

use std::sync::Mutex;

use dring_core::crypto::prekeys;
use dring_core::engine::groups;
use dring_core::engine::{DringEngine as CoreEngine, IdentityBundle};
use dring_core::sync::envelope::Envelope;
use serde_json::json;

uniffi::setup_scaffolding!();

/// Erreurs exposées à Kotlin.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum DringError {
    #[error("hexadécimal invalide")]
    InvalidHex,
    #[error("données invalides : {0}")]
    Invalid(String),
    #[error("moteur : {0}")]
    Engine(String),
}

type Result<T> = std::result::Result<T, DringError>;

fn unhex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(DringError::InvalidHex);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| DringError::InvalidHex))
        .collect()
}

fn unhex32(s: &str) -> Result<[u8; 32]> {
    unhex(s)?
        .try_into()
        .map_err(|_| DringError::Invalid("32 octets attendus".into()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bundle public au même format JSON que le binding web (dring:v2).
fn bundle_to_json(bundle: &IdentityBundle) -> serde_json::Value {
    json!({
        "identity": hex(&bundle.identity),
        "dhStatic": hex(&bundle.dh_static),
        "signature": hex(&bundle.signature),
        "signedPrekey": hex(&bundle.signed_prekey),
        "signedPrekeySignature": hex(&bundle.signed_prekey_signature),
        "oneTimePrekey": bundle.one_time_prekey.as_ref().map(|(k, _)| hex(k)),
        // Clé KEM de la Signed PreKey (PQXDH, dring:v3).
        "kemSpk": bundle.kem_spk.as_ref().map(|k| hex(k)),
        // Clé ML-DSA et signatures hybrides (dring:v4).
        "mldsaPk": bundle.mldsa_pk.as_ref().map(|k| hex(k)),
        "mldsaSignature": bundle.mldsa_signature.as_ref().map(|s| hex(s)),
        "mldsaSpkSignature": bundle.mldsa_spk_signature.as_ref().map(|s| hex(s)),
        "oneTimePrekeyId": bundle.one_time_prekey.as_ref().map(|(_, id)| id.to_string()),
    })
}

/// Reconstruit un bundle depuis son JSON (les signatures sont vérifiées
/// par le moteur dans add_contact).
fn parse_bundle(raw: &str) -> Result<IdentityBundle> {
    let v: serde_json::Value = serde_json::from_str(raw)
        .map_err(|_| DringError::Invalid("JSON de bundle invalide".into()))?;
    let field = |k: &str| -> Result<String> {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
            .ok_or_else(|| DringError::Invalid(format!("champ manquant : {k}")))
    };
    let opt = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
    let fixed = |k: &str, n: usize| -> Result<Vec<u8>> {
        let bytes = unhex(&field(k)?)?;
        if bytes.len() != n {
            return Err(DringError::Invalid(format!("{k} : {n} octets attendus")));
        }
        Ok(bytes)
    };
    let one_time_prekey = match (opt("oneTimePrekey"), opt("oneTimePrekeyId")) {
        (Some(key), Some(id)) => {
            let id = id
                .trim()
                .parse::<u64>()
                .map_err(|_| DringError::Invalid("identifiant de One-Time PreKey invalide".into()))?;
            Some((unhex32(&key)?, id))
        }
        (None, None) => None,
        _ => return Err(DringError::Invalid("One-Time PreKey incomplète".into())),
    };
    // Clé KEM de la Signed PreKey (dring:v3, PQXDH) : optionnelle.
    let kem_spk = match opt("kemSpk") {
        Some(s) => {
            let bytes = unhex(&s)?;
            if bytes.len() != prekeys::KEM_PK_BYTES {
                return Err(DringError::Invalid(format!(
                    "kemSpk : {} octets attendus",
                    prekeys::KEM_PK_BYTES
                )));
            }
            Some(bytes.try_into().unwrap())
        }
        None => None,
    };
    // Clé et signatures ML-DSA (signatures hybrides, dring:v4) :
    // optionnelles, le moteur exige les 2 signatures quand la clé est
    // annoncée.
    let mldsa_pk = match opt("mldsaPk") {
        Some(s) => {
            let bytes = unhex(&s)?;
            if bytes.len() != prekeys::MLDSA_PK_BYTES {
                return Err(DringError::Invalid(format!(
                    "mldsaPk : {} octets attendus",
                    prekeys::MLDSA_PK_BYTES
                )));
            }
            Some(bytes.try_into().unwrap())
        }
        None => None,
    };
    let mldsa_signature = match opt("mldsaSignature") {
        Some(s) => {
            let bytes = unhex(&s)?;
            if bytes.len() != prekeys::MLDSA_SIG_BYTES {
                return Err(DringError::Invalid(format!(
                    "mldsaSignature : {} octets attendus",
                    prekeys::MLDSA_SIG_BYTES
                )));
            }
            Some(bytes.try_into().unwrap())
        }
        None => None,
    };
    let mldsa_spk_signature = match opt("mldsaSpkSignature") {
        Some(s) => {
            let bytes = unhex(&s)?;
            if bytes.len() != prekeys::MLDSA_SIG_BYTES {
                return Err(DringError::Invalid(format!(
                    "mldsaSpkSignature : {} octets attendus",
                    prekeys::MLDSA_SIG_BYTES
                )));
            }
            Some(bytes.try_into().unwrap())
        }
        None => None,
    };
    Ok(IdentityBundle {
        identity: unhex32(&field("identity")?)?,
        dh_static: unhex32(&field("dhStatic")?)?,
        signature: fixed("signature", 64)?.try_into().unwrap(),
        signed_prekey: fixed("signedPrekey", 32)?.try_into().unwrap(),
        signed_prekey_signature: fixed("signedPrekeySignature", 64)?.try_into().unwrap(),
        kem_spk,
        mldsa_pk,
        mldsa_signature,
        mldsa_spk_signature,
        one_time_prekey,
    })
}

/// Message déchiffré en attente côté application.
#[derive(uniffi::Record)]
pub struct PendingMessage {
    pub id: u64,
    /// Identité Ed25519 de l'émetteur (hex).
    pub sender: String,
    pub text: String,
    /// Message de groupe décodé par le moteur (fan-out pairwise).
    pub group: Option<GroupMessageData>,
}

/// Message de groupe décodé par le moteur.
#[derive(uniffi::Record)]
pub struct GroupMessageData {
    /// Identifiant du groupe (hex).
    pub group_id: String,
    /// Numéro de séquence émis par l'expéditeur dans ce groupe.
    pub seq: u64,
    /// Nom du groupe (vue de l'expéditeur).
    pub name: String,
    /// Vue complète des membres, expéditeur inclus (hex).
    pub members: Vec<String>,
}

/// Groupe connu du moteur.
#[derive(uniffi::Record)]
pub struct GroupSummary {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
}

/// Fichier envoyé : identifiant de transfert + nombre de chunks.
#[derive(uniffi::Record)]
pub struct FileSent {
    pub transfer_id: String,
    pub chunks: u32,
}

/// Fichier complet reçu (une seule prise ; données brutes).
#[derive(uniffi::Record)]
pub struct FileReceived {
    pub transfer_id: String,
    pub sender: String,
    pub mime: String,
    pub name: String,
    pub data: Vec<u8>,
}

/// Moteur Dring (identité, sessions X3DH/Double Ratchet, groupes),
/// utilisable depuis n'importe quel thread Kotlin.
#[derive(uniffi::Object)]
pub struct DringEngine {
    inner: Mutex<CoreEngine>,
}

#[uniffi::export]
impl DringEngine {
    /// Nouveau moteur avec identité aléatoire (premier lancement).
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { inner: Mutex::new(CoreEngine::new()) }
    }

    /// Reconstruit le moteur depuis les secrets persistés (32 octets
    /// chacun) : même identité, mêmes groupes à réenregistrer.
    #[uniffi::constructor]
    pub fn from_secrets(identity_secret: Vec<u8>, dh_secret: Vec<u8>) -> Result<Self> {
        let identity_secret: [u8; 32] = identity_secret
            .try_into()
            .map_err(|_| DringError::Invalid("secret d'identité : 32 octets attendus".into()))?;
        let dh_secret: [u8; 32] = dh_secret
            .try_into()
            .map_err(|_| DringError::Invalid("secret DH : 32 octets attendus".into()))?;
        Ok(Self { inner: Mutex::new(CoreEngine::from_keys(identity_secret, dh_secret)) })
    }

    /// Recharge un moteur depuis un état complet snapshot() : prekeys,
    /// sessions ratchetées, contacts et groupes pairwise reprennent là
    /// où ils s'étaient arrêtés. Échoue proprement si l'état est
    /// illisible ou d'une version incompatible (features différentes).
    #[uniffi::constructor]
    pub fn from_snapshot(snapshot: Vec<u8>) -> Result<Self> {
        Ok(Self {
            inner: Mutex::new(
                CoreEngine::from_snapshot_json(&snapshot)
                    .map_err(|err| DringError::Engine(err.to_string()))?,
            ),
        })
    }

    /// Identité Ed25519 publique (hex).
    pub fn identity(&self) -> String {
        hex(&self.lock().identity())
    }

    /// Secret d'identité Ed25519 (à persister, Keystore recommandé).
    pub fn identity_secret(&self) -> Vec<u8> {
        self.lock().identity_secret_bytes().to_vec()
    }

    /// Secret X25519 statique (à persister, Keystore recommandé).
    pub fn dh_secret(&self) -> Vec<u8> {
        self.lock().dh_secret_bytes().to_vec()
    }

    /// État complet du moteur (JSON sérialisé) : identités, prekeys,
    /// sessions, contacts, groupes. À persister tel quel par l'app
    /// (fichier interne, de préférence chiffré via Keystore) et à
    /// recharger via from_snapshot au lancement suivant.
    pub fn snapshot(&self) -> Vec<u8> {
        self.lock().snapshot_json()
    }

    /// Bundle public signé, format JSON dring:v2 (QR, partage).
    pub fn bundle_json(&self) -> String {
        bundle_to_json(&self.lock().bundle()).to_string()
    }

    /// Ajoute un contact après vérification de son bundle signé.
    pub fn add_contact_json(&self, bundle: String) -> Result<()> {
        let bundle = parse_bundle(&bundle)?;
        self.lock()
            .add_contact(bundle)
            .map(|_| ())
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Chiffre un message pour un contact (Double Ratchet, X3DH à la
    /// première session) ; l'enveloppe part via transmissions_due.
    pub fn send(&self, to: String, text: String, now: u64) -> Result<()> {
        let to = unhex32(&to)?;
        self.lock()
            .send(&to, text.as_bytes(), now)
            .map(|_| ())
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Chiffre un message et renvoie l'enveloppe en hexadécimal, déjà
    /// marquée envoyée (transport manuel de test : le pair colle cette
    /// chaîne dans son champ de réception, quel que soit le canal).
    pub fn send_text_hex(&self, to: String, text: String, now: u64) -> Result<String> {
        let to = unhex32(&to)?;
        let env = self
            .lock()
            .send(&to, text.as_bytes(), now)
            .map_err(|err| DringError::Engine(err.to_string()))?;
        self.lock().mark_sent(env.id);
        Ok(hex(&env.to_bytes()))
    }

    /// Indique si une session chiffrée est établie avec ce contact.
    pub fn has_session(&self, peer: String) -> Result<bool> {
        let peer = unhex32(&peer)?;
        Ok(self.lock().has_session(&peer))
    }

    /// Safety number du contact (6 groupes de 5 chiffres) : empreinte
    /// des deux identités, à comparer hors bande pour détecter une
    /// substitution de clé (MITM).
    pub fn safety_number(&self, peer: String) -> Result<String> {
        let peer = unhex32(&peer)?;
        self.lock()
            .safety_number(&peer)
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Chiffre un message de groupe pour chaque membre (fan-out
    /// pairwise) ; les enveloppes partent via transmissions_due.
    pub fn send_group(&self, group_id: String, text: String, now: u64) -> Result<()> {
        let group_id = unhex32(&group_id)?;
        self.lock()
            .send_group(&group_id, text.as_bytes(), now)
            .map(|_| ())
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Déchiffre une enveloppe reçue (session existante ou SessionRequest
    /// X3DH v2) et met à jour les vues des groupes.
    pub fn receive(&self, envelope: Vec<u8>, now: u64) -> Result<()> {
        let envelope = Envelope::from_bytes(&envelope)
            .map_err(|err| DringError::Invalid(err.to_string()))?;
        self.lock()
            .receive(&envelope, now)
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Messages déchiffrés en attente (moteur et relais).
    pub fn pending_messages(&self, now: u64) -> Vec<PendingMessage> {
        self.lock()
            .pending_messages(now)
            .into_iter()
            .map(|msg| {
                let mut text = String::from_utf8_lossy(&msg.ciphertext).into_owned();
                let group = if msg.ciphertext.first() == Some(&groups::GROUP_TAG) {
                    groups::decode(&msg.ciphertext).ok().map(|view| {
                        text = String::from_utf8_lossy(&view.text).into_owned();
                        GroupMessageData {
                            group_id: hex(&view.group_id),
                            seq: view.seq,
                            name: view.name,
                            members: view.members.iter().map(|m| hex(m)).collect(),
                        }
                    })
                } else {
                    None
                };
                PendingMessage {
                    id: msg.id,
                    sender: hex(&msg.sender),
                    text,
                    group,
                }
            })
            .collect()
    }

    /// Enveloppes à transmettre maintenant (transport au choix de
    /// l'application : WebSocket, BLE, LoRa, synchro d'appareils).
    pub fn transmissions_due(&self, now: u64) -> Vec<Vec<u8>> {
        self.lock()
            .transmissions_due(now)
            .into_iter()
            .map(|envelope| envelope.to_bytes())
            .collect()
    }

    /// Confirme l'envoi d'une enveloppe (retire-la de la file).
    pub fn mark_sent(&self, id: u64) -> bool {
        self.lock().mark_sent(id)
    }

    /// Programme une nouvelle tentative (backoff côté moteur).
    pub fn mark_failed(&self, id: u64, now: u64) {
        self.lock().mark_failed(id, now);
    }

    /// Acquitte la réception d'un message (destinataire).
    pub fn acknowledge(&self, id: u64) -> bool {
        self.lock().acknowledge(id)
    }

    /// Crée un groupe parmi les contacts (le créateur est ajouté
    /// automatiquement) ; renvoie son identifiant (hex).
    pub fn create_group(&self, name: String, members: Vec<String>) -> Result<String> {
        let members = members
            .iter()
            .map(|m| unhex32(m))
            .collect::<Result<Vec<_>>>()?;
        let id = self
            .lock()
            .create_group(&name, &members)
            .map_err(|err| DringError::Engine(err.to_string()))?;
        Ok(hex(&id))
    }

    /// Réenregistre un groupe connu (les groupes du moteur sont en
    /// mémoire volatile) ; la vue des membres sera remise à jour par les
    /// prochains messages reçus.
    pub fn restore_group(&self, group_id: String, name: String, members: Vec<String>) -> Result<()> {
        let group_id = unhex32(&group_id)?;
        let members = members
            .iter()
            .map(|m| unhex32(m))
            .collect::<Result<Vec<_>>>()?;
        self.lock().restore_group(group_id, name, members);
        Ok(())
    }

    /// Envoie un fichier en chunks E2EE pairwise (max 8 Mio, 48 Kio
    /// par chunk) ; les enveloppes partent via transmissions_due.
    pub fn send_file(&self, peer: String, mime: String, name: String, data: Vec<u8>, now: u64) -> Result<FileSent> {
        let peer = unhex32(&peer)?;
        let sent = self
            .lock()
            .send_file(&peer, &mime, &name, &data, now)
            .map_err(|err| DringError::Engine(err.to_string()))?;
        Ok(FileSent { transfer_id: hex(&sent.transfer_id), chunks: sent.chunks as u32 })
    }

    /// Note vocale : audio ogg/opus, durée normalisée dans le nom.
    pub fn send_voice_note(&self, peer: String, audio: Vec<u8>, duration_ms: u32, now: u64) -> Result<FileSent> {
        let peer = unhex32(&peer)?;
        let sent = self
            .lock()
            .send_voice_note(&peer, &audio, duration_ms, now)
            .map_err(|err| DringError::Engine(err.to_string()))?;
        Ok(FileSent { transfer_id: hex(&sent.transfer_id), chunks: sent.chunks as u32 })
    }

    /// Fichiers complets reçus (une seule prise).
    pub fn take_files(&self) -> Vec<FileReceived> {
        self.lock()
            .take_completed_files()
            .into_iter()
            .map(|file| FileReceived {
                transfer_id: hex(&file.transfer_id),
                sender: hex(&file.sender),
                mime: file.mime,
                name: file.name,
                data: file.data,
            })
            .collect()
    }

    /// Groupes connus, triés par nom.
    pub fn groups(&self) -> Vec<GroupSummary> {
        self.lock()
            .groups()
            .into_iter()
            .map(|(id, name, members)| GroupSummary {
                id: hex(&id),
                name: name.to_string(),
                members: members.iter().map(|m| hex(m)).collect(),
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Groupes MLS (engine/mls.rs) : KeyPackages, welcomes, commits.
    // -----------------------------------------------------------------------

    /// KeyPackage MLS encodé de ce moteur (octets bruts), à remettre à un
    /// fondateur de groupe.
    pub fn mls_key_package(&self) -> Vec<u8> {
        self.lock().mls_key_package()
    }

    /// Crée un groupe MLS dont ce moteur est le fondateur : un KeyPackage
    /// encodé par invité. Renvoie l'identifiant du groupe (hex) et un
    /// welcome par invité, à transmettre pairwise (le receive du
    /// destinataire déclenche le join).
    pub fn mls_create_group(&self, member_packages: Vec<Vec<u8>>) -> Result<MlsGroupCreated> {
        let created = self
            .lock()
            .mls_create_group(&member_packages)
            .map_err(|err| DringError::Engine(err.to_string()))?;
        Ok(MlsGroupCreated {
            group_id: hex(&created.group_id),
            welcomes: created
                .welcomes
                .iter()
                .map(|(to, welcome)| MlsWelcome { to: hex(to), welcome: welcome.clone() })
                .collect(),
        })
    }

    /// Rejoint un groupe MLS à partir d'un welcome reçu hors flux ; le
    /// receive le fait déjà automatiquement. Renvoie l'identifiant (hex).
    pub fn mls_join(&self, welcome: Vec<u8>) -> Result<String> {
        let id = self
            .lock()
            .mls_join(&welcome)
            .map_err(|err| DringError::Engine(err.to_string()))?;
        Ok(hex(&id))
    }

    /// Ajoute un membre (KeyPackage encodé) : commit vers les membres
    /// actuels, welcome vers le nouveau. Les enveloppes partent aussi via
    /// transmissions_due.
    pub fn mls_add_member(&self, group_id: String, package: Vec<u8>, now: u64) -> Result<Vec<Vec<u8>>> {
        let group_id = unhex32(&group_id)?;
        self.lock()
            .mls_add_member(&group_id, &package, now)
            .map(|envelopes| envelopes.iter().map(|envelope| envelope.to_bytes()).collect())
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Renouvelle ses clés dans le groupe (commit vers tous les membres).
    pub fn mls_self_update(&self, group_id: String, now: u64) -> Result<Vec<Vec<u8>>> {
        let group_id = unhex32(&group_id)?;
        self.lock()
            .mls_self_update(&group_id, now)
            .map(|envelopes| envelopes.iter().map(|envelope| envelope.to_bytes()).collect())
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Retire un membre par son identité (hex) : commit vers les restants.
    pub fn mls_remove_member(&self, group_id: String, identity: String, now: u64) -> Result<Vec<Vec<u8>>> {
        let group_id = unhex32(&group_id)?;
        let identity = unhex32(&identity)?;
        self.lock()
            .mls_remove_member(&group_id, &identity, now)
            .map(|envelopes| envelopes.iter().map(|envelope| envelope.to_bytes()).collect())
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Chiffre un message de groupe (0x23) et le diffuse pairwise.
    pub fn mls_send(&self, group_id: String, text: String, now: u64) -> Result<Vec<Vec<u8>>> {
        let group_id = unhex32(&group_id)?;
        self.lock()
            .mls_send(&group_id, text.as_bytes(), now)
            .map(|envelopes| envelopes.iter().map(|envelope| envelope.to_bytes()).collect())
            .map_err(|err| DringError::Engine(err.to_string()))
    }

    /// Groupes MLS connus (état volatile) : identifiant (hex) et époque.
    pub fn mls_groups(&self) -> Vec<MlsGroupSummary> {
        self.lock()
            .mls_group_ids()
            .into_iter()
            .map(|(id, epoch)| MlsGroupSummary { group_id: hex(&id), epoch })
            .collect()
    }
}

impl DringEngine {
    fn lock(&self) -> std::sync::MutexGuard<'_, CoreEngine> {
        self.inner.lock().expect("moteur corrompu")
    }
}

/// Welcome MLS à transmettre au membre visé (hors flux pairwise).
#[derive(uniffi::Record)]
pub struct MlsWelcome {
    /// Identité Ed25519 du destinataire (hex).
    pub to: String,
    /// Trame welcome 0x22 brute.
    pub welcome: Vec<u8>,
}

/// Groupe MLS créé par ce moteur (fondateur).
#[derive(uniffi::Record)]
pub struct MlsGroupCreated {
    /// Identifiant du groupe (hex).
    pub group_id: String,
    /// Un welcome par invité, dans l'ordre des invités.
    pub welcomes: Vec<MlsWelcome>,
}

/// Groupe MLS connu du moteur (état volatile).
#[derive(uniffi::Record)]
pub struct MlsGroupSummary {
    /// Identifiant du groupe (hex).
    pub group_id: String,
    /// Époque courante du groupe.
    pub epoch: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reprend_prekeys_et_session() {
        let alice = DringEngine::new();
        let bob = DringEngine::new();
        alice.add_contact_json(bob.bundle_json()).expect("contact alice");
        bob.add_contact_json(alice.bundle_json()).expect("contact bob");
        let env = alice.send_text_hex(bob.identity(), "salut".into(), 1000).expect("envoi");
        bob.receive(unhex(&env).expect("hex"), 1000).expect("reception");

        // Rechargement complet : même identité, même bundle, session
        // ratchetée restaurée (le 2e message est déchiffré).
        let restored = DringEngine::from_snapshot(bob.snapshot()).expect("restore");
        assert_eq!(restored.identity(), bob.identity());
        assert_eq!(restored.bundle_json(), bob.bundle_json());
        let env2 = alice.send_text_hex(bob.identity(), "encore".into(), 1001).expect("envoi 2");
        restored.receive(unhex(&env2).expect("hex"), 1001).expect("reception 2");
        let msgs = restored.pending_messages(1001);
        assert!(!msgs.is_empty());
        assert_eq!(msgs[0].text, "encore");
    }

    /// Deux moteurs liés (bundles vérifiés dans les deux sens).
    fn engine_pair() -> (DringEngine, DringEngine) {
        let alice = DringEngine::new();
        let bob = DringEngine::new();
        alice.add_contact_json(bob.bundle_json()).unwrap();
        bob.add_contact_json(alice.bundle_json()).unwrap();
        (alice, bob)
    }

    #[test]
    fn safety_number_and_session() {
        let (alice, bob) = engine_pair();
        let id = bob.identity();
        // 6 groupes de 5 chiffres, chiffres ASCII et espaces uniquement.
        let n = alice.safety_number(id.clone()).unwrap();
        assert_eq!(n.split(' ').count(), 6);
        assert!(n.chars().all(|c| c.is_ascii_digit() || c == ' '));
        // Pas de session avant le premier message.
        assert!(!alice.has_session(id.clone()).unwrap());
        alice.send(bob.identity(), "bonjour".into(), 1000).unwrap();
        assert!(alice.has_session(id).unwrap());
    }

    #[test]
    fn roundtrip_pairwise() {
        let (alice, bob) = engine_pair();
        alice.send(bob.identity(), "salut bob".into(), 1000).unwrap();
        let due = alice.transmissions_due(1000);
        assert_eq!(due.len(), 1);
        bob.receive(due[0].clone(), 1000).unwrap();
        let pending = bob.pending_messages(1000);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].text, "salut bob");
        assert_eq!(pending[0].sender, alice.identity());
        assert!(pending[0].group.is_none());
    }

    #[test]
    fn from_secrets_keeps_identity() {
        let alice = DringEngine::new();
        let clone = DringEngine::from_secrets(alice.identity_secret(), alice.dh_secret()).unwrap();
        assert_eq!(alice.identity(), clone.identity());
        // Identité et clé DH stables ; le lot d'OPK est régénéré au
        // rechargement, donc le bundle JSON complet change (OPK incluse).
        let a: serde_json::Value = serde_json::from_str(&alice.bundle_json()).unwrap();
        let b: serde_json::Value = serde_json::from_str(&clone.bundle_json()).unwrap();
        assert_eq!(a["identity"], b["identity"]);
        assert_eq!(a["dhStatic"], b["dhStatic"]);
        assert_ne!(a["oneTimePrekey"], b["oneTimePrekey"]);
    }

    #[test]
    fn invalid_bundle_rejected() {
        let alice = DringEngine::new();
        assert!(alice.add_contact_json("{\"identity\":\"00\"}".into()).is_err());
        assert!(alice.add_contact_json("pas du json".into()).is_err());
    }

    #[test]
    fn group_fanout_and_discovery() {
        let alice = DringEngine::new();
        let bob = DringEngine::new();
        let carol = DringEngine::new();
        bob.add_contact_json(alice.bundle_json()).unwrap();
        carol.add_contact_json(alice.bundle_json()).unwrap();
        // Le fan-out chiffre pour chaque membre : alice doit les connaître.
        alice.add_contact_json(bob.bundle_json()).unwrap();
        alice.add_contact_json(carol.bundle_json()).unwrap();
        let gid = alice
            .create_group("équipe".into(), vec![bob.identity(), carol.identity()])
            .unwrap();
        alice.send_group(gid.clone(), "premier message du groupe".into(), 2000).unwrap();
        let due = alice.transmissions_due(2000);
        assert_eq!(due.len(), 2);
        // Chaque enveloppe n'est livrée qu'à son destinataire.
        for bytes in &due {
            let envelope = Envelope::from_bytes(bytes).unwrap();
            if envelope.recipient == unhex32(&bob.identity()).unwrap() {
                bob.receive(bytes.clone(), 2000).unwrap();
            } else {
                carol.receive(bytes.clone(), 2000).unwrap();
            }
        }
        let pending = bob.pending_messages(2000);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].text, "premier message du groupe");
        assert_eq!(pending[0].sender, alice.identity());
        let group = pending[0].group.as_ref().expect("message de groupe");
        assert_eq!(group.group_id, gid);
        assert_eq!(group.name, "équipe");
        assert_eq!(group.members.len(), 3);
        // Découverte : carol voit le groupe sans le connaître avant.
        let groups = carol.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].id, gid);
        assert_eq!(groups[0].name, "équipe");
        assert_eq!(groups[0].members.len(), 3);
    }

    #[test]
    fn restore_group_then_send() {
        let (alice, bob) = engine_pair();
        let gid = alice.create_group("voisins".into(), vec![bob.identity()]).unwrap();
        // Moteur reconstruit depuis les secrets : les groupes sont perdus.
        let clone = DringEngine::from_secrets(alice.identity_secret(), alice.dh_secret()).unwrap();
        clone.add_contact_json(bob.bundle_json()).unwrap();
        assert!(clone.groups().is_empty());
        clone
            .restore_group(gid.clone(), "voisins".into(), vec![alice.identity(), bob.identity()])
            .unwrap();
        clone.send_group(gid, "après restauration".into(), 3000).unwrap();
        let due = clone.transmissions_due(3000);
        assert_eq!(due.len(), 1);
        bob.receive(due[0].clone(), 3000).unwrap();
        let pending = bob.pending_messages(3000);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].text, "après restauration");
        assert_eq!(pending[0].group.as_ref().unwrap().name, "voisins");
    }

    #[test]
    fn file_roundtrip_between_engines() {
        let (alice, bob) = engine_pair();
        let data: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
        let sent = alice
            .send_file(bob.identity(), "application/octet-stream".into(), "donnees.bin".into(), data.clone(), 1000)
            .unwrap();
        assert!(sent.chunks >= 3);
        for envelope in alice.transmissions_due(1000) {
            bob.receive(envelope, 1000).unwrap();
        }
        let done = bob.take_files();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].name, "donnees.bin");
        assert_eq!(done[0].mime, "application/octet-stream");
        assert_eq!(done[0].sender, alice.identity());
        assert_eq!(done[0].data, data);
        assert!(bob.take_files().is_empty());
    }

    #[test]
    fn voice_note_roundtrip_between_engines() {
        let (alice, bob) = engine_pair();
        let ogg: Vec<u8> = (0..50_000usize).map(|i| (i % 7) as u8).collect();
        alice.send_voice_note(bob.identity(), ogg.clone(), 4200, 1000).unwrap();
        for envelope in alice.transmissions_due(1000) {
            bob.receive(envelope, 1000).unwrap();
        }
        let done = bob.take_files();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].mime, "audio/ogg");
        assert!(done[0].name.contains("4200ms"));
        assert_eq!(done[0].data, ogg);
    }

    #[test]
    fn envelope_failure_marks_retry() {
        let (alice, bob) = engine_pair();
        alice.send(bob.identity(), "à transmettre".into(), 1000).unwrap();
        let due = alice.transmissions_due(1000);
        let id = Envelope::from_bytes(&due[0]).unwrap().id;
        alice.mark_failed(id, 1001);
        // Rien n'est parti immédiatement (backoff), mais l'enveloppe reste
        // due après le délai de nouvelle tentative.
        let due2 = alice.transmissions_due(4601);
        assert_eq!(due2.len(), 1);
        assert!(alice.mark_sent(Envelope::from_bytes(&due2[0]).unwrap().id));
        assert!(!alice.transmissions_due(1003).iter().any(|bytes| Envelope::from_bytes(bytes).unwrap().id == id));
    }
}
