//! dring-p2p : binaire de test de la couche P2P de Dring.
//!
//! Usage :
//!
//! ```text
//! dring-p2p [--port 4001] [--seed graine] [--fil a,b,c]
//! ```
//!
//! Le binaire écoute en TCP, se découvre avec les autres instances du
//! LAN par mDNS (dial automatique), s'abonne aux fils demandés, publie
//! chaque ligne lue sur l'entrée standard et affiche les messages
//! reçus. Mode TEST : le payload est transmis tel quel (la couche 0x30
//! est un transport aveugle) ; le chiffrement E2EE reste celui du
//! moteur, à brancher pour un usage réel.

use dring_core::p2p;
use dring_core::p2p::swarm::{
    build_swarm, keypair_from_seed, kademlia_bootstrap, listen, on_event, publish, subscribe,
    GossipEvent,
};
use futures::StreamExt;
use libp2p::swarm::SwarmEvent;
use sha2::{Digest, Sha256};
use tokio::io::AsyncBufReadExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut port: u16 = 4001;
    let mut seed_txt = String::from("dring-p2p");
    let mut threads: Vec<String> = vec!["general".to_string()];
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = args.next().ok_or("--port attend une valeur")?.parse()?,
            "--seed" => seed_txt = args.next().ok_or("--seed attend une valeur")?,
            "--fil" => {
                threads = args
                    .next()
                    .ok_or("--fil attend une valeur")?
                    .split(',')
                    .map(str::to_string)
                    .collect();
            }
            other => return Err(format!("argument inconnu : {other}").into()),
        }
    }

    // Graine dérivée de --seed : deux instances avec la même graine
    // partagent la même identité libp2p (à éviter en test).
    let mut hasher = Sha256::new();
    hasher.update(seed_txt.as_bytes());
    let seed: [u8; 32] = hasher.finalize().into();

    let keypair = keypair_from_seed(seed)?;
    let mut swarm = build_swarm(keypair)?;
    listen(&mut swarm, &format!("/ip4/0.0.0.0/tcp/{port}"))?;
    for fil in &threads {
        subscribe(&mut swarm, fil)?;
    }

    eprintln!("dring-p2p : PeerId local {}", swarm.local_peer_id());
    eprintln!("dring-p2p : écoute tcp/{port}, fils {threads:?}");
    eprintln!("dring-p2p : une ligne = une publication sur '{}'", threads[0]);

    let mut stdin = tokio::io::BufReader::new(tokio::io::stdin()).lines();

    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::Behaviour(be) => match be {
                        GossipEvent::Gossipsub(libp2p::gossipsub::Event::Message { message, .. }) => {
                            match p2p::decode(&message.data) {
                                Ok(env) => {
                                    let text = String::from_utf8_lossy(&env.payload);
                                    eprintln!("[{}] {}", env.thread, text);
                                }
                                Err(e) => eprintln!("enveloppe invalide : {e}"),
                            }
                        }
                        other => {
                            for peer in on_event(&mut swarm, other) {
                                eprintln!("pair découvert et dialé : {peer}");
                                // La DHT s'amorce dès qu'un pair est connu
                                // (échec silencieux tant qu'il n'y en a pas).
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
                        let env = p2p::P2pEnvelope {
                            version: p2p::P2P_VERSION,
                            thread: threads[0].clone(),
                            payload: text.into_bytes(),
                        };
                        match publish(&mut swarm, &env.thread, &p2p::encode(&env)?) {
                            Ok(id) => eprintln!("publié : {id:?}"),
                            Err(e) => eprintln!("échec de publication : {e}"),
                        }
                    }
                    None => break,
                }
            }
        }
    }
    Ok(())
}
