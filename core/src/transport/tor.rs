//! Transport Tor : onion services v3 via un proxy SOCKS5.
//!
//! Compatible avec le démon Tor système ou arti en mode proxy SOCKS5.
//! L'intégration arti native (crate arti-client, sans proxy externe) est
//! planifiée ; le chemin SOCKS5 fonctionne dès aujourd'hui et ne fuit ni IP
//! ni DNS : tout le trafic reste dans le réseau Tor.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::channel::{self, NoiseChannel};
use super::TransportError;
use crate::crypto::keys;

/// Transport Tor : établit des canaux chiffrés vers des onion services.
pub struct TorTransport {
    socks5_addr: String,
}

impl TorTransport {
    /// socks5_addr : "127.0.0.1:9050" (tor) ou le port SOCKS5 d'arti.
    pub fn new(socks5_addr: impl Into<String>) -> Self {
        Self { socks5_addr: socks5_addr.into() }
    }

    /// Ouvre un canal chiffré vers un onion service via SOCKS5.
    pub async fn connect_onion(
        &self,
        onion: &str,
        port: u16,
        dh_static: &keys::DhKeyPair,
        identity: &keys::IdentityKeyPair,
    ) -> Result<NoiseChannel<TcpStream>, TransportError> {
        let mut stream = TcpStream::connect(&self.socks5_addr).await?;

        // Négociation SOCKS5 : pas d'authentification locale.
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        if reply != [0x05, 0x00] {
            return Err(TransportError::Unavailable("socks5 negotiation failed".into()));
        }

        // CONNECT via nom de domaine : le résolveur .onion appartient à Tor.
        let host = if onion.ends_with(".onion") { onion.to_string() } else { format!("{onion}.onion") };
        let mut request = vec![0x05, 0x01, 0x00, 0x00, host.len() as u8];
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await?;

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[1] != 0x00 {
            return Err(TransportError::Unavailable("tor connect refused".into()));
        }
        // Consommer l'adresse de liaison renvoyée par le proxy.
        match head[3] {
            0x01 => { let mut b = [0u8; 6]; stream.read_exact(&mut b).await?; }
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                let mut b = vec![0u8; 1 + l[0] as usize];
                stream.read_exact(&mut b).await?;
            }
            0x04 => { let mut b = [0u8; 18]; stream.read_exact(&mut b).await?; }
            _ => return Err(TransportError::Unavailable("unexpected socks5 reply".into())),
        }

        // Canal Noise de bout en bout par-dessus le circuit Tor.
        channel::connect_channel(stream, dh_static, identity).await
    }
}
