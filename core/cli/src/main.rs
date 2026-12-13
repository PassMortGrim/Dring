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
//! Les bundles s'échangent par fichiers, instances en marche :
//! `/export alice.json` puis, chez le pair, `/contact alice.json`
//! (et réciproquement). Pas d'inconnus par défaut, c'est une
//! propriété de sécurité du moteur. L'état complet du moteur
//! (identités, prekeys, sessions ratchetées, contacts) persiste dans
//! dring-p2p-<seed>.snapshot.json : après un redémarrage, le bundle
//! publié est IDENTIQUE (pas besoin de ré-échanger les bundles) et
//! les conversations en cours continuent de déchiffrer.
//! Chaque ligne tapée est chiffrée par le moteur (X3DH + Double
//! Ratchet, wire SessionRequest 0x01 / Data 0x02), transportée dans
//! l'enveloppe P2P 0x30 par gossip, déchiffrée et affichée chez le
//! pair. L'identité du moteur est dérivée de --seed (stable d'un
//! lancement à l'autre) ; le registre des contacts persiste dans
//! dring-p2p-<seed>.state.json et l'état du moteur dans
//! dring-p2p-<seed>.snapshot.json. `--horodatage` préfixe l'affichage
//! d'une heure UTC (option de confort, à la manière d'un réglage
//! d'app).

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
    if !s.len().is_multiple_of(2) {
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

/// Fiche d'un contact dans le registre local : bundle (avec l'OPK
/// retirée dès qu'une session est établie) et état de session.
#[derive(serde::Serialize, serde::Deserialize)]
struct ContactFiche {
    bundle: BundleJson,
    #[serde(default)]
    session: bool,
}

/// Registre persistant (dring-p2p-<seed>.state.json).
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Etat {
    contacts: Vec<ContactFiche>,
}

fn load_etat(path: &str) -> Etat {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_etat(path: &str, etat: &Etat) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(path, serde_json::to_string_pretty(etat)?)?;
    Ok(())
}

/// Persiste l'état complet du moteur (identités, prekeys, sessions,
/// contacts) dans le snapshot JSON. Appelé après chaque mutation : un
/// redémarrage reprend exactement là où l'instance s'était arrêtée.
fn save_snapshot(engine: &DringEngine, path: &str) {
    if let Err(e) = std::fs::write(path, engine.snapshot_json()) {
        eprintln!("snapshot non sauvegardé : {e}");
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

/// Ajoute un contact depuis un fichier bundle (démarrage ou /contact).
fn ajouter_contact(
    engine: &mut DringEngine,
    etat: &mut Etat,
    path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let bj: BundleJson = serde_json::from_slice(&std::fs::read(path)?)?;
    let bundle = bj.to_bundle()?;
    let id_hex = hex(&bundle.identity);
    engine.add_contact(bundle)?;
    match etat
        .contacts
        .iter_mut()
        .find(|f| f.bundle.identity == id_hex)
    {
        // Fiche existante : le bundle frais remplace l'ancien. Utile
        // après une première installation du pair ou si son snapshot a
        // été perdu (ses prekeys ont alors été régénérées).
        Some(f) => {
            f.bundle = bj;
            f.session = false;
            eprintln!("contact actualisé (bundle frais) : {id_hex}");
        }
        None => {
            etat.contacts.push(ContactFiche {
                bundle: bj,
                session: false,
            });
            eprintln!("contact ajouté : {id_hex}");
        }
    }
    Ok(())
}

/// Décode une publication gossip : enveloppe P2P 0x30 -> Envelope
/// moteur -> déchiffrement -> affichage des nouveaux messages.
fn traiter_recu(
    engine: &mut DringEngine,
    vus: &mut HashSet<([u8; 32], u64)>,
    horodatage: bool,
    fil: &str,
    data: &[u8],
    snapshot: &str,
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
            let _ = engine.acknowledge(m.id);
        }
    }
    // Le moteur a pu changer (session établie, dédup, acquittement) :
    // le snapshot reflète le nouvel état.
    save_snapshot(engine, snapshot);
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = parse_opts()?;

    // Moteur : état complet restauré depuis le snapshot s'il existe
    // (identités, prekeys, sessions, contacts) ; sinon, identité
    // dérivée de --seed (stable d'un lancement à l'autre, premier
    // lancement).
    let state_path = opts
        .state
        .clone()
        .unwrap_or_else(|| format!("dring-p2p-{}.state.json", opts.seed));
    let snapshot_path = if let Some(base) = state_path.strip_suffix(".state.json") {
        format!("{base}.snapshot.json")
    } else {
        format!("{state_path}.snapshot.json")
    };
    let mut etat: Etat = load_etat(&state_path);
    let mut engine = match std::fs::read(&snapshot_path) {
        Ok(bytes) => match DringEngine::from_snapshot_json(&bytes) {
            Ok(e) => {
                eprintln!("état restauré : {snapshot_path}");
                e
            }
            Err(e) => {
                eprintln!("snapshot illisible ({e}) : moteur recréé depuis --seed");
                DringEngine::from_keys(derive(&opts.seed, "identity"), derive(&opts.seed, "dh"))
            }
        },
        Err(_) => DringEngine::from_keys(derive(&opts.seed, "identity"), derive(&opts.seed, "dh")),
    };

    // Export du bundle (à transmettre au pair avant de discuter).
    if let Some(path) = &opts.export_bundle {
        let json = serde_json::to_string_pretty(&BundleJson::from_bundle(&engine.bundle()))?;
        std::fs::write(path, json)?;
        eprintln!("bundle exporté : {path}");
    }
    // Fichier bundle réécrit à chaque démarrage : IDENTIQUE d'un
    // lancement à l'autre tant que le snapshot existe (prekeys
    // conservées). Le pair n'a plus besoin de refaire /contact après
    // un simple redémarrage de cette instance.
    let bundle_path = format!("dring-p2p-{}.bundle.json", opts.seed);
    let json = serde_json::to_string_pretty(&BundleJson::from_bundle(&engine.bundle()))?;
    std::fs::write(&bundle_path, json)?;
    eprintln!("bundle à jour : {bundle_path}");

    // Nouveaux contacts (fichiers bundle fournis en argument).
    for path in &opts.contacts {
        if let Err(e) = ajouter_contact(&mut engine, &mut etat, path) {
            eprintln!("ajout refusé ({path}) : {e}");
        }
    }
    // Contacts du registre : identités conservées (résolution de
    // --dest). Sans snapshot (premier lancement, ou snapshot perdu),
    // les bundles du registre datent d'avant : un /contact avec le
    // .bundle.json frais du pair remet la fiche à jour.
    if !etat.contacts.is_empty() {
        eprintln!("registre : {} contact(s) connu(s)", etat.contacts.len());
    }
    save_etat(&state_path, &etat)?;
    // Snapshot écrit dès le premier lancement : le pair (ou un
    // redémarrage) repartira avec ces prekeys.
    save_snapshot(&engine, &snapshot_path);

    // Destinataire : --dest <hex>, sinon l'unique contact connu. Sans
    // contact au démarrage, l'instance reste en marche : /export puis
    // /contact complètent le registre avant le premier message.
    let mut dest_hex: Option<String> = match &opts.dest {
        Some(h) => {
            let v = unhex(h)?;
            if v.len() != 32 {
                return Err("--dest attend une identité de 32 octets hex".into());
            }
            Some(hex(&v))
        }
        None => match etat.contacts.len() {
            1 => Some(etat.contacts[0].bundle.identity.clone()),
            0 => {
                eprintln!(
                    "aucun contact : tapez /export <fichier>, transmettez-le au pair, puis /contact <fichier>"
                );
                None
            }
            _ => return Err("plusieurs contacts : précisez --dest <identity hex>".into()),
        },
    };
    let mut dest: Option<[u8; 32]> = match &dest_hex {
        Some(h) => Some(unhex(h)?.try_into().expect("32 octets vérifiés")),
        None => None,
    };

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
    match &dest_hex {
        Some(h) => eprintln!(
            "dring-p2p : une ligne = un message chiffré (X3DH + Double Ratchet) vers {h}"
        ),
        None => eprintln!(
            "dring-p2p : une ligne = un message chiffré (destinataire à définir par /contact)"
        ),
    }

    let mut stdin = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut vus: HashSet<([u8; 32], u64)> = HashSet::new();

    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::Behaviour(be) => match be {
                        GossipEvent::Gossipsub(libp2p::gossipsub::Event::Message { message, .. }) => {
                            let fil = message.topic.to_string();
                            traiter_recu(
                                &mut engine,
                                &mut vus,
                                opts.horodatage,
                                &fil,
                                &message.data,
                                &snapshot_path,
                            );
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
                        let t = text.trim();
                        if t.is_empty() {
                            continue;
                        }
                        // Commandes locales : /export écrit le bundle
                        // courant (stable grâce au snapshot), /contact
                        // charge celui du pair.
                        if let Some(rest) = t.strip_prefix("/export ") {
                            let path = rest.trim();
                            match serde_json::to_string_pretty(&BundleJson::from_bundle(
                                &engine.bundle(),
                            )) {
                                Ok(json) => match std::fs::write(path, json) {
                                    Ok(()) => eprintln!("bundle exporté : {path}"),
                                    Err(e) => eprintln!("écriture impossible : {e}"),
                                },
                                Err(e) => eprintln!("sérialisation impossible : {e}"),
                            }
                            continue;
                        }
                        if let Some(rest) = t.strip_prefix("/contact ") {
                            if let Err(e) = ajouter_contact(&mut engine, &mut etat, rest.trim()) {
                                eprintln!("ajout refusé : {e}");
                            }
                            if let Err(e) = save_etat(&state_path, &etat) {
                                eprintln!("sauvegarde impossible : {e}");
                            }
                            save_snapshot(&engine, &snapshot_path);
                            continue;
                        }
                        let now = maintenant();
                        // Destinataire résolu au fil de l'eau : le premier
                        // contact connu (démarrage ou /contact) devient le
                        // pair par défaut tant que --dest n'est pas imposé.
                        if dest.is_none() {
                            match etat.contacts.len() {
                                1 => {
                                    let h = etat.contacts[0].bundle.identity.clone();
                                    eprintln!("destinataire : {h}");
                                    let d: [u8; 32] = unhex(&h)?
                                        .try_into()
                                        .expect("32 octets vérifiés");
                                    dest = Some(d);
                                    dest_hex = Some(h);
                                }
                                0 => {
                                    eprintln!(
                                        "aucun destinataire : /contact <fichier> d'abord"
                                    );
                                    continue;
                                }
                                _ => {
                                    eprintln!(
                                        "plusieurs contacts : relancez avec --dest <identity hex>"
                                    );
                                    continue;
                                }
                            }
                        }
                        let dest = dest.expect("destinataire résolu ci-dessus");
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
                                        // Première session avec ce pair : la
                                        // fiche le note (l'OPK consommée est
                                        // retirée, côté moteur et snapshot).
                                        if let Some(f) = etat
                                            .contacts
                                            .iter_mut()
                                            .find(|f| Some(f.bundle.identity.as_str()) == dest_hex.as_deref())
                                        {
                                            if !f.session {
                                                f.session = true;
                                                f.bundle.one_time_prekey = None;
                                                save_etat(&state_path, &etat)?;
                                            }
                                        }
                                        // Le ratchet a avancé : snapshot immédiat.
                                        save_snapshot(&engine, &snapshot_path);
                                    }
                                    Err(e) => {
                                        eprintln!("échec de publication : {e}");
                                        engine.mark_failed(env.id, maintenant());
                                    }
                                }
                            }
                            Err(e) => eprintln!("échec de chiffrement : {e}"),
                        }
                    }
                    None => break,
                }
            }
        }
    }
    save_etat(&state_path, &etat)?;
    save_snapshot(&engine, &snapshot_path);
    Ok(())
}
