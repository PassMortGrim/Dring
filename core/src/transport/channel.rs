//! Canal chiffré Noise XX (crate snow) + liaison des identités Ed25519.
//!
//! Le pattern Noise_XX_25519_ChaChaPoly_SHA256 établit un canal chiffré
//! mutuellement authentifié sans infrastructure de certificats. L'identité
//! Ed25519 de chaque pair est ensuite liée à sa clé Noise par une signature :
//! un man-in-the-middle est détecté, et la vérification hors bande se fait
//! par comparaison des clés publiques (QR code).

use snow::{Builder, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::TransportError;
use crate::crypto::keys;

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const MAX_FRAME: usize = 256 * 1024;
const IDENTITY_MSG_LEN: usize = 96; // clé publique Ed25519 (32) + signature (64)

/// Canal chiffré de bout en bout au-dessus d'un flux asynchrone.
pub struct NoiseChannel<S> {
    noise: TransportState,
    stream: S,
    remote_identity: [u8; 32],
}

impl<S> NoiseChannel<S> {
    /// Identité Ed25519 du pair distant, liée à sa clé Noise par signature.
    pub fn remote_identity(&self) -> [u8; 32] {
        self.remote_identity
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> NoiseChannel<S> {
    /// Chiffre et envoie une frame (préfixe de longueur + ciphertext Noise).
    pub async fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        let mut buf = vec![0u8; plaintext.len() + 64];
        let n = self
            .noise
            .write_message(plaintext, &mut buf)
            .map_err(|_| TransportError::Handshake)?;
        frame_send(&mut self.stream, &buf[..n]).await?;
        Ok(())
    }

    /// Reçoit et déchiffre une frame.
    pub async fn receive(&mut self) -> Result<Vec<u8>, TransportError> {
        let frame = frame_read(&mut self.stream).await?;
        let mut buf = vec![0u8; frame.len() + 64];
        let n = self
            .noise
            .read_message(&frame, &mut buf)
            .map_err(|_| TransportError::Handshake)?;
        Ok(buf[..n].to_vec())
    }
}

/// Établit un canal chiffré en tant qu'initiateur (client).
pub async fn connect_channel<S>(
    mut stream: S,
    dh_static: &keys::DhKeyPair,
    identity: &keys::IdentityKeyPair,
) -> Result<NoiseChannel<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut hs = noise_handshake_initiator(&dh_static.secret_bytes())?;
    let mut buf = [0u8; 65535];

    // Message 1 : -> e
    let n = hs.write_message(&[], &mut buf).map_err(|_| TransportError::Handshake)?;
    frame_send(&mut stream, &buf[..n]).await?;

    // Message 2 : <- e, ee
    let frame = frame_read(&mut stream).await?;
    hs.read_message(&frame, &mut buf).map_err(|_| TransportError::Handshake)?;

    // Message 3 : -> s, se
    let n = hs.write_message(&[], &mut buf).map_err(|_| TransportError::Handshake)?;
    frame_send(&mut stream, &buf[..n]).await?;

    let noise = hs.into_transport_mode().map_err(|_| TransportError::Handshake)?;
    let remote_noise = remote_static(&noise)?;
    let mut channel = NoiseChannel { noise, stream, remote_identity: [0u8; 32] };

    // Liaison identité : pub Ed25519 || signature(clé Noise locale).
    let mut msg = Vec::with_capacity(IDENTITY_MSG_LEN);
    msg.extend_from_slice(&identity.public_bytes());
    msg.extend_from_slice(&identity.sign(&dh_static.public_bytes()).to_bytes());
    channel.send(&msg).await?;
    let remote = channel.receive().await?;
    channel.remote_identity = verify_identity(&remote, &remote_noise)?;

    Ok(channel)
}

/// Établit un canal chiffré en tant que répondeur (serveur).
pub async fn accept_channel<S>(
    mut stream: S,
    dh_static: &keys::DhKeyPair,
    identity: &keys::IdentityKeyPair,
) -> Result<NoiseChannel<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut hs = noise_handshake_responder(&dh_static.secret_bytes())?;
    let mut buf = [0u8; 65535];

    let frame = frame_read(&mut stream).await?;
    hs.read_message(&frame, &mut buf).map_err(|_| TransportError::Handshake)?;

    let n = hs.write_message(&[], &mut buf).map_err(|_| TransportError::Handshake)?;
    frame_send(&mut stream, &buf[..n]).await?;

    let frame = frame_read(&mut stream).await?;
    hs.read_message(&frame, &mut buf).map_err(|_| TransportError::Handshake)?;

    let noise = hs.into_transport_mode().map_err(|_| TransportError::Handshake)?;
    let remote_noise = remote_static(&noise)?;
    let mut channel = NoiseChannel { noise, stream, remote_identity: [0u8; 32] };

    let remote = channel.receive().await?;
    channel.remote_identity = verify_identity(&remote, &remote_noise)?;

    let mut msg = Vec::with_capacity(IDENTITY_MSG_LEN);
    msg.extend_from_slice(&identity.public_bytes());
    msg.extend_from_slice(&identity.sign(&dh_static.public_bytes()).to_bytes());
    channel.send(&msg).await?;

    Ok(channel)
}

fn noise_handshake_initiator(local_static: &[u8; 32]) -> Result<snow::HandshakeState, TransportError> {
    let params: snow::params::NoiseParams = PATTERN.parse().map_err(|_| TransportError::Handshake)?;
    Builder::new(params)
        .local_private_key(local_static)
        .map_err(|_| TransportError::Handshake)?
        .build_initiator()
        .map_err(|_| TransportError::Handshake)
}

fn noise_handshake_responder(local_static: &[u8; 32]) -> Result<snow::HandshakeState, TransportError> {
    let params: snow::params::NoiseParams = PATTERN.parse().map_err(|_| TransportError::Handshake)?;
    Builder::new(params)
        .local_private_key(local_static)
        .map_err(|_| TransportError::Handshake)?
        .build_responder()
        .map_err(|_| TransportError::Handshake)
}

fn remote_static(noise: &TransportState) -> Result<[u8; 32], TransportError> {
    noise
        .get_remote_static()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .ok_or(TransportError::Handshake)
}

fn verify_identity(msg: &[u8], remote_noise: &[u8; 32]) -> Result<[u8; 32], TransportError> {
    if msg.len() != IDENTITY_MSG_LEN {
        return Err(TransportError::Handshake);
    }
    let mut id_pub = [0u8; 32];
    id_pub.copy_from_slice(&msg[..32]);
    let Ok(signature) = ed25519_dalek::Signature::from_slice(&msg[32..]) else {
        return Err(TransportError::Handshake);
    };
    if !keys::IdentityKeyPair::verify(&id_pub, remote_noise, &signature) {
        return Err(TransportError::Handshake);
    }
    Ok(id_pub)
}

async fn frame_send<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) -> Result<(), TransportError> {
    if data.len() > MAX_FRAME {
        return Err(TransportError::TooLarge { max: MAX_FRAME });
    }
    stream.write_all(&(data.len() as u32).to_be_bytes()).await?;
    stream.write_all(data).await?;
    Ok(())
}

async fn frame_read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, TransportError> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(TransportError::TooLarge { max: MAX_FRAME });
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    async fn echo_server(
        stream: DuplexStream,
        dh: keys::DhKeyPair,
        id: keys::IdentityKeyPair,
        expected_peer: [u8; 32],
    ) -> Vec<u8> {
        let mut channel = accept_channel(stream, &dh, &id).await.expect("server handshake");
        assert_eq!(channel.remote_identity(), expected_peer);
        let msg = channel.receive().await.expect("server receive");
        channel.send(&msg).await.expect("server echo");
        msg
    }

    #[tokio::test]
    async fn secure_channel_round_trip() {
        let client_id = keys::IdentityKeyPair::generate();
        let server_id = keys::IdentityKeyPair::generate();
        let (client_dh, server_dh) = (keys::DhKeyPair::generate(), keys::DhKeyPair::generate());
        let (client_side, server_side) = tokio::io::duplex(65535);

        let client_pub = client_id.public_bytes();
        let server_pub = server_id.public_bytes();
        let handle = tokio::spawn(echo_server(server_side, server_dh, server_id, client_pub));

        let mut channel = connect_channel(client_side, &client_dh, &client_id)
            .await
            .expect("client handshake");
        assert_eq!(channel.remote_identity(), server_pub);
        channel.send(b"ping").await.expect("send");
        let received = handle.await.expect("join");
        assert_eq!(received, b"ping");
    }
}
