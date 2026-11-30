//! Transport TCP direct vers un serveur Dring auto-hébergé ou fédéré.
//!
//! Chaque connexion est un canal Noise chiffré de bout en bout (channel.rs) :
//! le serveur ne peut pas lire les échanges, et les adresses des pairs ne
//! sont jamais journalisées (protection des métadonnées).

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::channel::{self, NoiseChannel};
use super::TransportError;
use crate::crypto::keys;

/// Ouvre un canal chiffré vers un serveur.
pub async fn dial(
    addr: &str,
    dh_static: &keys::DhKeyPair,
    identity: &keys::IdentityKeyPair,
) -> Result<NoiseChannel<TcpStream>, TransportError> {
    let stream = TcpStream::connect(addr).await?;
    channel::connect_channel(stream, dh_static, identity).await
}

/// Accepte les connexions entrantes ; chaque canal accepté est transmis sur
/// le récepteur renvoyé. Boucle conçue pour tourner dans une tâche dédiée.
pub async fn serve(
    listener: TcpListener,
    dh_static: keys::DhKeyPair,
    identity: keys::IdentityKeyPair,
) -> Result<mpsc::Receiver<NoiseChannel<TcpStream>>, TransportError> {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer_addr)) = listener.accept().await else { break };
            let dh = dh_static.clone();
            let id = identity.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                if let Ok(ch) = channel::accept_channel(stream, &dh, &id).await {
                    let _ = tx.send(ch).await;
                }
            });
        }
    });
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn dial_and_serve_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let server_dh = keys::DhKeyPair::generate();
        let server_id = keys::IdentityKeyPair::generate();
        let server_pub = server_id.public_bytes();
        let mut rx = serve(listener, server_dh, server_id).await.unwrap();

        let client_dh = keys::DhKeyPair::generate();
        let client_id = keys::IdentityKeyPair::generate();
        let client_pub = client_id.public_bytes();

        tokio::spawn(async move {
            let mut ch = dial(&addr, &client_dh, &client_id).await.unwrap();
            ch.send(b"hello dring").await.unwrap();
        });

        let mut server_ch = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout")
            .expect("accepted channel");
        assert_eq!(server_ch.remote_identity(), client_pub);

        let msg = tokio::time::timeout(Duration::from_secs(5), server_ch.receive())
            .await
            .expect("timeout")
            .expect("message");
        assert_eq!(msg, b"hello dring");
        let _ = server_pub;
    }
}
