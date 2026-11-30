//! Pont applicatif serveur/relais : le protocole entre clients et relais.
//!
//! Le même binaire fait office de serveur auto-hébergé ou de simple pair
//! relais. Le protocole, au-dessus du canal Noise chiffré :
//!
//!   Client -> relais :
//!     0x10 RelayPut   : [0x10][len u32][enveloppe]      -> ack [0x01|0x00]
//!     0x11 RelayFetch : [0x11][identité 32]             -> livraison 0x12
//!   Relais -> client :
//!     0x12 RelayDeliver : [0x12][count u32]([len u32][enveloppe])*
//!
//! Le relais scelle l'expéditeur (sealed sender) et ne peut rien lire :
//! les enveloppes restent chiffrées de bout en bout jusqu'au destinataire.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;

use crate::engine::DringEngine;
use crate::sync::envelope::Envelope;
use crate::sync::forwarder::Forwarder;
use crate::transport::channel::NoiseChannel;

const RELAY_PUT: u8 = 0x10;
const RELAY_FETCH: u8 = 0x11;
const RELAY_DELIVER: u8 = 0x12;

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("transport error: {0}")]
    Transport(#[from] crate::transport::TransportError),
    #[error("relay refused (quota, duplicate or malformed)")]
    Refused,
    #[error("malformed relay response")]
    Malformed,
}

/// Boucle du relais : accepte les canaux déjà authentifiés (Noise) et les
/// traite jusqu'à fermeture. Un canal = une connexion client/pair.
pub async fn serve_relay<S>(
    mut channels: tokio::sync::mpsc::Receiver<NoiseChannel<S>>,
    forwarder: Arc<AsyncMutex<Forwarder>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    while let Some(channel) = channels.recv().await {
        let forwarder = forwarder.clone();
        tokio::spawn(handle_channel(channel, forwarder));
    }
}

async fn handle_channel<S>(mut channel: NoiseChannel<S>, forwarder: Arc<AsyncMutex<Forwarder>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    loop {
        let Ok(message) = channel.receive().await else { return };
        match message.first().copied() {
            Some(RELAY_PUT) => {
                if message.len() < 5 {
                    return;
                }
                let len = u32::from_be_bytes([message[1], message[2], message[3], message[4]]) as usize;
                if message.len() != 5 + len {
                    return;
                }
                let Ok(mut envelope) = Envelope::from_bytes(&message[5..]) else { return };
                envelope.seal_sender();
                let accepted = forwarder.lock().await.accept(envelope);
                let ack = [u8::from(accepted)];
                if channel.send(&ack).await.is_err() {
                    return;
                }
            }
            Some(RELAY_FETCH) => {
                if message.len() != 33 {
                    return;
                }
                let mut recipient = [0u8; 32];
                recipient.copy_from_slice(&message[1..]);
                let envelopes = forwarder.lock().await.flush(&recipient);
                let mut response = vec![RELAY_DELIVER];
                response.extend_from_slice(&(envelopes.len() as u32).to_be_bytes());
                for envelope in &envelopes {
                    let bytes = envelope.to_bytes();
                    response.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    response.extend_from_slice(&bytes);
                }
                if channel.send(&response).await.is_err() {
                    return;
                }
            }
            _ => return,
        }
    }
}

/// Côté client : dépose une enveloppe au relais (sealed sender) et attend l'acquis.
pub async fn relay_put<S>(
    channel: &mut NoiseChannel<S>,
    envelope: &mut Envelope,
) -> Result<(), RelayError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    envelope.seal_sender();
    let bytes = envelope.to_bytes();
    let mut message = vec![RELAY_PUT];
    message.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    message.extend_from_slice(&bytes);
    channel.send(&message).await?;
    let ack = channel.receive().await?;
    match ack.first() {
        Some(&1) => Ok(()),
        _ => Err(RelayError::Refused),
    }
}

/// Côté client : récupère les enveloppes en attente pour une identité.
pub async fn relay_fetch<S>(
    channel: &mut NoiseChannel<S>,
    identity: &[u8; 32],
) -> Result<Vec<Envelope>, RelayError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut message = vec![RELAY_FETCH];
    message.extend_from_slice(identity);
    channel.send(&message).await?;
    let response = channel.receive().await?;

    if response.len() < 5 || response[0] != RELAY_DELIVER {
        return Err(RelayError::Malformed);
    }
    let count = u32::from_be_bytes([response[1], response[2], response[3], response[4]]) as usize;
    let mut offset = 5;
    let mut envelopes = Vec::with_capacity(count);
    for _ in 0..count {
        if response.len() < offset + 4 {
            return Err(RelayError::Malformed);
        }
        let len = u32::from_be_bytes(response[offset..offset + 4].try_into().expect("4 bytes")) as usize;
        offset += 4;
        if response.len() < offset + len {
            return Err(RelayError::Malformed);
        }
        let envelope = Envelope::from_bytes(&response[offset..offset + len]).map_err(|_| RelayError::Malformed)?;
        envelopes.push(envelope);
        offset += len;
    }
    Ok(envelopes)
}

/// Pousse toutes les transmissions dûes du moteur vers le relais et met à
/// jour la file d'envoi (sent/failed avec backoff). Renvoie le nombre remis.
pub async fn deliver_due<S>(
    engine: &mut DringEngine,
    channel: &mut NoiseChannel<S>,
    now: u64,
) -> Result<usize, RelayError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let due = engine.transmissions_due(now);
    let mut delivered = 0;
    for mut envelope in due {
        if relay_put(channel, &mut envelope).await.is_ok() {
            engine.mark_sent(envelope.id);
            delivered += 1;
        } else {
            engine.mark_failed(envelope.id, now);
        }
    }
    Ok(delivered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys;
    use crate::sync::forwarder::Forwarder;
    use crate::transport::channel::{accept_channel, connect_channel};
    use tokio::io::DuplexStream;
    use tokio::sync::mpsc;

    fn linked_pair() -> (DringEngine, DringEngine) {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).unwrap();
        bob.add_contact(alice.bundle()).unwrap();
        (alice, bob)
    }

    async fn spawn_relay() -> (mpsc::Sender<NoiseChannel<DuplexStream>>, Arc<AsyncMutex<Forwarder>>) {
        let forwarder = Arc::new(AsyncMutex::new(Forwarder::new(100)));
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(serve_relay(rx, forwarder.clone()));
        (tx, forwarder)
    }

    async fn connect_client(
        tx: &mpsc::Sender<NoiseChannel<DuplexStream>>,
        relay_dh: &keys::DhKeyPair,
        relay_id: &keys::IdentityKeyPair,
    ) -> NoiseChannel<DuplexStream> {
        // Côté relais : accepter le canal Noise et le pousser à la boucle.
        let relay_dh = relay_dh.clone();
        let relay_id = relay_id.clone();
        let (relay_side, client_side) = tokio::io::duplex(65535);
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Ok(channel) = accept_channel(relay_side, &relay_dh, &relay_id).await {
                let _ = tx.send(channel).await;
            }
        });
        connect_channel(client_side, &keys::DhKeyPair::generate(), &keys::IdentityKeyPair::generate())
            .await
            .expect("client handshake")
    }

    #[tokio::test]
    async fn relay_end_to_end() {
        let (mut alice, mut bob) = linked_pair();
        let relay_dh = keys::DhKeyPair::generate();
        let relay_id = keys::IdentityKeyPair::generate();
        let (tx, _forwarder) = spawn_relay().await;

        // Alice chiffre et dépose son message via le relais.
        let _ = alice.send(&bob.identity(), b"via relais", 1000).unwrap();
        let mut channel_a = connect_client(&tx, &relay_dh, &relay_id).await;
        assert_eq!(deliver_due(&mut alice, &mut channel_a, 1000).await.unwrap(), 1);

        // Bob récupère ses enveloppes, déchiffre et lit.
        let mut channel_b = connect_client(&tx, &relay_dh, &relay_id).await;
        let fetched = relay_fetch(&mut channel_b, &bob.identity()).await.unwrap();
        assert_eq!(fetched.len(), 1);
        bob.receive(&fetched[0], 1000).unwrap();
        let messages = bob.pending_messages(1000);
        assert_eq!(messages[0].ciphertext, b"via relais");
        // Sealed sender : le champ sender vu du relais est masqué.
        assert_eq!(fetched[0].sender, [0u8; 32]);
    }
}
