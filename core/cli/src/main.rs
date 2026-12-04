//! dring-p2p : binaire de test E2EE de Dring sur la couche P2P.
//!
//! Usage :
//!
//! ```text
//! # Alice (terminal 1) : exporte son bundle, charge celui de Bob
//! dring-p2p --seed alice --port 4001 --export-bundle alice.json --contact bob.json
//! # Bob (terminal 2) : idem en croisant les bundles
//! dring-p2p --seed bob --port 4002 --export-bundle bob.json --contact alice.json
//! ```
//!
//! Les bundles s'échangent par fichiers AVANT de discuter : pas
//! d'inconnus par défaut, c'est une propriété de sécurité du moteur.
//! Chaque ligne tapée est chiffrée par le moteur (X3DH + Double
//! Ratchet, wire SessionRequest 0x01 / Data 0x02), transportée dans
//! l'enveloppe P2P 0x30 par gossip, déchiffrée et affichée chez le
//! pair. L'état du moteur (identité, ratchets, boîtes) persiste dans
//! dring-p2p-<seed>.state. `--horodatage` préfixe l'affichage d'une
//! heure UTC (option de confort, à la manière d'un réglage d'app).

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use dring_core::engine::{DringEngine, IdentityBundle};
use dring_core::p2p;
use dring_core::p2p::swarm::{
    build_swarm, kademlia_bootstrap, keypair_from_seed, listen, on_event, publish, subscribe,
    GossipEvent,
};
use dring_core::sync::envelope::Envelope;
use futures::StreamExt;
use libp2p::swarm::SwarmEvent;
use sha2::{Digest, Sha256};
use tokio::io::AsyncBufReadExt;

/// Options de la ligne de commande.
struct Opts {
    port: u16,
    seed: String,
    fils: Vec<String>,
    export_bundle: Option<String>,
    contacts: Vec<String>,
    state: Option<String>,
    horodatage: bool,
    dest: Option<String>,
}

fn parse_opts() -> Result<Opts, Box<dyn std::error::Error>> {
    let mut port: u16 = 4001;
    let mut seed = String::from("dring-p2p");
    let mut fils = vec!["general".to_string()];
    let mut export_bundle = None;
    let mut contacts = Vec::new();
    let mut state = None;
    let mut horodatage = false;
    let mut dest = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = args.next().ok_or("--port attend une valeur")?.parse()?,
            "--seed" => seed = args.next().ok_or("--seed attend une valeur")?,
            "--fil" => {
                fils = args
                    .next()
                    .ok_or("--fil attend une valeur")?
                    .split(',')
                    .map(str::to_string)
                    .collect();
            }
            "--export-bundle" => {
                export_bundle = Some(args.next().ok_or("--export-bundle attend un fichier")?)
            }
            "--contact" => contacts.push(args.next().ok_or("--contact attend un fichier")?),
            "--state" => state = Some(args.next().ok_or("--state attend un fichier")?),
            "--dest" => dest = Some(args.next().ok_or("--dest attend un hex")?),
            "--horodatage" => horodatage = true,
            other => return Err(format!("argument inconnu : {other}").into()),
        }
    }
    Ok(Opts {
        port,
        seed,
        fils,
        export_bundle,
        contacts,
        state,
        horodatage,
        dest,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if s.len() % 2 != 0 {
        return Err(format!("hex de longueur impaire : {s}").into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(Into::into))
        .collect()
}

fn arr32(s: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let v = unhex(s)?;
    v.try_into().map_err(|_| "clé de 32 octets attendue".into())
}

fn arr64(s: &str) -> Result<[u8; 64], Box<dyn std::error::Error>> {
    let v = unhex(s)?;
    v.try_into().map_err(|_| "signature de 64 octets attendue".into())
}

/// Bundle sérialisé en JSON (échange par fichier entre instances).
#[derive(serde::Serialize, serde::Deserialize)]
struct BundleJson {
    identity: String,
    dh_static: String,
    signature: String,
    signed_prekey: String,
    signed_prekey_signature: String,
    one_time_prekey: Option<(String, u64)>,
}

impl BundleJson {
    fn from_bundle(b: &IdentityBundle) -> Self {
        Self {
            identity: hex(&b.identity),
            dh_static: hex(&b.dh_static),
            signature: hex(&b.signature),
            signed_prekey: hex(&b.signed_prekey),
            signed_prekey_signature: hex(&b.signed_prekey_signature),
            one_time_prekey: b.one_time_prekey.map(|(k, id)| (hex(&k), id)),
        }
    }

    fn to_bundle(&self) -> Result<IdentityBundle, Box<dyn std::error::Error>> {
        Ok(IdentityBundle {
            identity: arr32(&self.identity)?,
            dh_static: arr32(&self.dh_static)?,
            signature: arr64(&self.signature)?,
            signed_prekey: arr32(&self.signed_prekey)?,
            signed_prekey_signature: arr64(&self.signed_prekey_signature)?,
            one_time_prekey: match &self.one_time_prekey {
                Some((k, id)) => Some((arr32(k)?, *id)),
                None => None,
            },
        })
    }
}

fn maintenant() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Heure UTC pour l'option --horodatage.
fn heure(now: u64) -> String {
    let s = now % 86400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// Graine dérivée de --seed (test uniquement : en réel, aléatoire).
fn derive(seed: &str, usage: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"dring-p2p:");
    h.update(usage.as_bytes());
    h.update(b":");
    h.update(seed.as_bytes());
    h.finalize().into()
}

fn save(path: &str, engine: &DringEngine) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(path, engine.serialize())?;
    Ok(())
}

fn load_connus(path: &str) -> Vec<String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_known(path: &str, connus: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(path, serde_json::to_string_pretty(connus)?)?;
    Ok(())
}

/// Décode une publication gossip : enveloppe P2P 0x30 -> Envelope
/// moteur -> déchiffrement -> affichage des nouveaux messages.
fn traiter_recu(
    engine: &mut DringEngine,
    vus: &mut HashSet<([u8; 32], u64)>,
    horodatage: bool,
    state_path: &str,
    fil: &str,
    data: &[u8],
) {
    let now = maintenant();
    let enveloppe = match p2p::decode(data) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("enveloppe P2P invalide : {e}");
            return;
        }
    };
    let env = match Envelope::from_bytes(&enveloppe.payload) {
        Ok(e) => e,
        Err(_) => {
            eprintln!("enveloppe moteur invalide sur '{fil}'");
            return;
        }
    };
    match engine.receive(&env, now) {
        Ok(()) => {}
        Err(dring_core::engine::EngineError::NotForMe) => return,
        Err(dring_core::engine::EngineError::Duplicate) => return,
        Err(dring_core::engine::EngineError::UnknownContact) => {
            eprintln!("message d'un inconnu sur '{fil}' : ajoutez son bundle (--contact) et relancez");
            return;
        }
        Err(e) => {
            eprintln!("réception refusée : {e}");
            return;
        }
    }
    for m in engine.pending_messages(now) {
        if vus.insert((m.sender, m.id)) {
            let texte = String::from_utf8_lossy(&m.ciphertext);
            let qui = hex(&m.sender);
            let horo = if horodatage {
                format!("{} ", heure(now))
            } else {
                String::new()
            };
            eprintln!("[{fil}] {horo}{} : {texte}", &qui[..8]);
            engine.acknowledge(m.id);
        }
    }
    if let Err(e) = save(state_path, engine) {
        eprintln!("sauvegarde impossible : {e}");
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = parse_opts()?;

    // Moteur : état persistant (identité, sessions, ratchets, boîtes)
    // pour que les sessions survivent aux redémarrages.
    let state_path = opts
        .state
        .clone()
        .unwrap_or_else(|| format!("dring-p2p-{}.state", opts.seed));
    let mut engine = match std::fs::read(&state_path) {
        Ok(bytes) => DringEngine::parse(&bytes)?,
        Err(_) => {
            let identity = derive(&opts.seed, "identity");
            let dh = derive(&opts.seed, "dh");
            DringEngine::from_keys(identity, dh)
        }
    };
    save(&state_path, &engine)?;

    // Export du bundle (à transmettre au pair avant de discuter).
    if let Some(path) = &opts.export_bundle {
        let json = serde_json::to_string_pretty(&BundleJson::from_bundle(&engine.bundle()))?;
        std::fs::write(path, json)?;
        eprintln!("bundle exporté : {path}");
    }

    // Contacts : registre local des identités déjà ajoutées (protège
    // d'un bundle périmé, dont l'OPK a pu être consommée).
    let known_path = format!("{state_path}.contacts.json");
    let mut connus = load_connus(&known_path);
    for path in &opts.contacts {
        let bj: BundleJson = serde_json::from_slice(&std::fs::read(path)?)?;
        let bundle = bj.to_bundle()?;
        let id_hex = hex(&bundle.identity);
        if connus.iter().any(|c| c == &id_hex) {
            eprintln!("contact déjà connu : {id_hex}");
        } else {
            match engine.add_contact(bundle) {
                Ok(_) => {
                    eprintln!("contact ajouté : {id_hex}");
                    connus.push(id_hex);
                }
                Err(e) => eprintln!("ajout refusé pour {id_hex} : {e}"),
            }
        }
    }
    save_known(&known_path, &connus)?;
    save(&state_path, &engine)?;

    // Destinataire : --dest <hex>, sinon l'unique contact connu.
    let dest_hex: String = match &opts.dest {
        Some(h) => {
            let v = unhex(h)?;
            if v.len() != 32 {
                return Err("--dest attend une identité de 32 octets hex".into());
            }
            hex(&v)
        }
        None => {
            if connus.len() == 1 {
                connus[0].clone()
            } else if connus.is_empty() {
                return Err("aucun contact : échangez les bundles (--export-bundle chez le pair, --contact ici)".into());
            } else {
                return Err("plusieurs contacts : précisez --dest <identity hex>".into());
            }
        }
    };
    let dest: [u8; 32] = unhex(&dest_hex)?.try_into().expect("32 octets vérifiés");

    let p2p_seed = derive(&opts.seed, "libp2p");
    let keypair = keypair_from_seed(p2p_seed)?;
    let mut swarm = build_swarm(keypair)?;
    listen(&mut swarm, &format!("/ip4/0.0.0.0/tcp/{}", opts.port))?;
    for fil in &opts.fils {
        subscribe(&mut swarm, fil)?;
    }

    eprintln!("dring-p2p : PeerId local {}", swarm.local_peer_id());
    eprintln!("dring-p2p : identité moteur {}", hex(&engine.identity()));
    eprintln!("dring-p2p : écoute tcp/{}, fils {:?}", opts.port, opts.fils);
    eprintln!(
        "dring-p2p : une ligne = un message chiffré (X3DH + Double Ratchet) vers {dest_hex}"
    );

    let mut stdin = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut vus: HashSet<([u8; 32], u64)> = HashSet::new();

    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::Behaviour(be) => match be {
                        GossipEvent::Gossipsub(libp2p::gossipsub::Event::Message { message, .. }) => {
                            let fil = message.topic.to_string();
                            traiter_recu(&mut engine, &mut vus, opts.horodatage, &state_path, &fil, &message.data);
                        }
                        other => {
                            for peer in on_event(&mut swarm, other) {
                                eprintln!("pair découvert et dialé : {peer}");
                                // La DHT s'amorce dès qu'un pair est connu.
                                if let Err(e) = kademlia_bootstrap(&mut swarm) {
                                    eprintln!("bootstrap DHT en attente : {e}");
                                }
                            }
                        }
                    },
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        eprintln!("connecté : {peer_id}");
                    }
                    _ => {}
                }
            }
            line = stdin.next_line() => {
                match line? {
                    Some(text) => {
                        if text.trim().is_empty() {
                            continue;
                        }
                        let now = maintenant();
                        match engine.send(&dest, text.as_bytes(), now) {
                            Ok(env) => {
                                let enveloppe = p2p::P2pEnvelope {
                                    version: p2p::P2P_VERSION,
                                    thread: opts.fils[0].clone(),
                                    payload: env.to_bytes(),
                                };
                                match publish(&mut swarm, &enveloppe.thread, &p2p::encode(&enveloppe)?) {
                                    Ok(_) => {
                                        engine.mark_sent(env.id);
                                    }
                                    Err(e) => {
                                        eprintln!("échec de publication : {e}");
                                        engine.mark_failed(env.id, maintenant());
                                    }
                                }
                                save(&state_path, &engine)?;
                            }
                            Err(e) => eprintln!("échec de chiffrement : {e}"),
                        }
                    }
                    None => break,
                }
            }
        }
    }
    save(&state_path, &engine)?;
    Ok(())
}
