//! Transport QUIC (RFC 9000) vers un serveur Dring auto-hébergé.
//!
//! QUIC apporte l'établissement rapide, le multiplexage de flux sans
//! blocage mutuel et la migration de connexion (l'appareil change de
//! réseau sans perdre la session). Chaque flux bidirectionnel porte un
//! canal Noise (channel.rs), parité exacte avec TCP : le protocole
//! relais (relay.rs) s'y retrouve sans une ligne changée.
//!
//! TLS 1.3 est natif au QUIC. Le serveur génère un certificat auto-signé
//! au démarrage et publie son empreinte SHA-256, à épingler côté client
//! (même philosophie que l'épinglage Noise du relais WebSocket). Sans
//! épinglage, le certificat est accepté : le canal Noise mutuellement
//! authentifié reste alors le garde-fou (un intermédiaire ne peut pas
//! lire, seulement relayer à son insu).
//!
//! ALPN `dring` : annoncé par le client et exigé par le serveur (quic-go
//! rejette toute connexion dont l'ALPN ne correspond pas).
//!
//! Feature `quic` (quinn + rustls) : jamais dans default, jamais pour
//! WASM ; la pile P2P libp2p active QUIC séparément (feature libp2p).

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::crypto::rustls::QuicClientConfig;
use quinn::Endpoint;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::channel::{self, NoiseChannel};
use super::TransportError;
use crate::crypto::keys;

/// Serveur QUIC en écoute : adresse locale réelle (port effectif),
/// empreinte SHA-256 du certificat auto-signé (à épingler côté client)
/// et récepteur des canaux acceptés (à passer à serve_relay).
pub struct QuicRelay {
    pub addr: SocketAddr,
    pub fingerprint: [u8; 32],
    pub channels: mpsc::Receiver<NoiseChannel<BiStream>>,
}

/// Écoute QUIC ; chaque connexion entrante ouvre des flux bidirectionnels,
/// chacun devenant un canal Noise authentifié (parité avec tcp::serve).
pub async fn serve(
    addr: &str,
    dh_static: keys::DhKeyPair,
    identity: keys::IdentityKeyPair,
) -> Result<QuicRelay, TransportError> {
    // Certificat auto-signé : contenu sans intérêt pour la confidentialité
    // (le canal Noise fait le travail), il ne sert qu'au handshake TLS.
    let genere = rcgen::generate_simple_self_signed(vec!["dring".to_string()])
        .map_err(|e| TransportError::Unavailable(format!("certificat : {e}")))?;
    let cert_der = genere.cert.der().clone();
    let cle = PrivatePkcs8KeyDer::from(genere.key_pair.serialize_der());
    // TLS 1.3 (rustls, provider explicite) avec ALPN "dring" exigé :
    // quic-go refuse toute connexion dont l'ALPN ne correspond pas, le
    // client Rust l'annonce aussi (dial / dial_stream).
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Unavailable(format!("tls : {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], cle.into())
        .map_err(|e| TransportError::Unavailable(format!("tls : {e}")))?;
    tls.alpn_protocols = vec![b"dring".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
            .map_err(|e| TransportError::Unavailable(format!("tls : {e}")))?,
    ));
    let cible: SocketAddr = addr
        .parse()
        .map_err(|e| TransportError::Unavailable(format!("adresse : {e}")))?;
    let endpoint = Endpoint::server(config, cible).map_err(TransportError::Io)?;
    let local = endpoint.local_addr()?;
    let empreinte_cert = empreinte(&cert_der);

    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        while let Some(connexion) = endpoint.accept().await {
            let tx = tx.clone();
            let dh = dh_static.clone();
            let id = identity.clone();
            tokio::spawn(async move {
                let Ok(connexion) = connexion.await else { return };
                // Un flux bidirectionnel = un canal client/pair (parité TCP).
                while let Ok((send, recv)) = connexion.accept_bi().await {
                    let dh = dh.clone();
                    let id = id.clone();
                    let tx = tx.clone();
                    let flux_connexion = connexion.clone();
                    tokio::spawn(async move {
                        let stream = BiStream { connexion: flux_connexion, send, recv };
                        if let Ok(ch) = channel::accept_channel(stream, &dh, &id).await {
                            let _ = tx.send(ch).await;
                        }
                    });
                }
            });
        }
    });

    Ok(QuicRelay {
        addr: local,
        fingerprint: empreinte_cert,
        channels: rx,
    })
}

/// Ouvre un flux QUIC brut (TLS 1.3, ALPN `dring`, épinglage du
/// certificat) sans canal Noise : pour les hôtes qui pilotent leur
/// propre protocole au-dessus du flux (binding Android vers le listener
/// relais Go). dial() superpose ensuite le canal Noise standard.
pub async fn dial_stream(addr: &str, pin: Option<&[u8; 32]>) -> Result<BiStream, TransportError> {
    // ring volontaire (légèreté, WASM-amical). La dépréciation signale
    // l'absence d'échange de clés post-quantique dans TLS 1.3 : assumé, la
    // confidentialité repose sur le canal Noise/MLS par-dessus QUIC ; TLS
    // n'ouvre que le tunnel, jamais le contenu.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(Verificateur {
        pin: pin.copied(),
        provider: provider.clone(),
    });
    let mut rustls_client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Unavailable(format!("tls : {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    rustls_client.alpn_protocols = vec![b"dring".to_vec()];
    let quinn_client = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(rustls_client)
            .map_err(|e| TransportError::Unavailable(format!("tls : {e}")))?,
    ));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().expect("adresse locale valide"))
        .map_err(TransportError::Io)?;
    endpoint.set_default_client_config(quinn_client);
    let cible: SocketAddr = addr
        .parse()
        .map_err(|e| TransportError::Unavailable(format!("adresse : {e}")))?;
    let connexion = endpoint
        .connect(cible, "dring")
        .map_err(|e| TransportError::Unavailable(format!("connexion : {e}")))?
        .await
        .map_err(|e| TransportError::Unavailable(format!("connexion : {e}")))?;
    let (send, recv) = connexion
        .open_bi()
        .await
        .map_err(|e| TransportError::Unavailable(format!("flux : {e}")))?;
    Ok(BiStream { connexion, send, recv })
}

/// Ouvre un canal chiffré (Noise) vers un serveur QUIC. pin : empreinte
/// SHA-256 attendue du certificat (épinglage) ; aucune : certificat accepté,
/// le canal Noise reste l'authentification décisive.
pub async fn dial(
    addr: &str,
    pin: Option<&[u8; 32]>,
    dh_static: &keys::DhKeyPair,
    identity: &keys::IdentityKeyPair,
) -> Result<NoiseChannel<BiStream>, TransportError> {
    let stream = dial_stream(addr, pin).await?;
    channel::connect_channel(stream, dh_static, identity).await
}

/// Flux bidirectionnel QUIC vu comme un seul flux tokio (AsyncRead +
/// AsyncWrite), pour porter NoiseChannel comme sur une socket TCP.
/// La connexion QUIC est détenue par le flux : il reste ouvert tant que
/// le canal vit, même une fois le dial_stream() qui l'a ouvert terminé
/// (QUIC ferme la connexion dès que son dernier handle est libéré, sans
/// drainer les données en attente ; le drop du flux ferme la connexion).
pub struct BiStream {
    connexion: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Les écritures quinn sont poussées dès poll_write : rien à faire.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Vérificateur TLS : accepte (ou épingle) le certificat auto-signé du
/// serveur. Le canal Noise mutuellement authentifié reste systématique
/// par-dessus : ce vérificateur est de la défense en profondeur.
#[derive(Debug)]
struct Verificateur {
    pin: Option<[u8; 32]>,
    provider: rustls::crypto::CryptoProvider,
}

impl rustls::client::danger::ServerCertVerifier for Verificateur {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(pin) = &self.pin {
            if empreinte(end_entity) != *pin {
                return Err(rustls::Error::General("certificat non épinglé".into()));
            }
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Empreinte SHA-256 d'un certificat (format d'épinglage côté client).
pub fn empreinte(cert: &CertificateDer<'_>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hacheur = Sha256::new();
    hacheur.update(cert.as_ref());
    hacheur.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DringEngine;
    use crate::relay::serve_relay;
    use std::sync::Arc as StdArc;
    use std::time::Duration;
    use tokio::sync::Mutex as AsyncMutex;

    fn linked_pair() -> (DringEngine, DringEngine) {
        let mut alice = DringEngine::new();
        let mut bob = DringEngine::new();
        alice.add_contact(bob.bundle()).unwrap();
        bob.add_contact(alice.bundle()).unwrap();
        (alice, bob)
    }

    #[tokio::test]
    async fn canal_quic_aller_retour() {
        let serveur = serve(
            "127.0.0.1:0",
            keys::DhKeyPair::generate(),
            keys::IdentityKeyPair::generate(),
        )
        .await
        .unwrap();
        let QuicRelay { addr, channels, .. } = serveur;
        let mut rx = channels;

        let client_dh = keys::DhKeyPair::generate();
        let client_id = keys::IdentityKeyPair::generate();
        let client_pub = client_id.public_bytes();
        // QUIC : la connexion se ferme dès que le client libère son dernier
        // handle, sans drainer les flux en attente (TCP laisse passer les
        // données déjà écrites avant le FIN, QUIC non). Le client garde donc
        // son canal ouvert tant que le serveur n'a pas lu le message : le
        // récepteur vit dans la tâche cliente, l'émetteur reste dans le test
        // (async move capturait les deux, le garde-fou se résolvait aussitôt).
        let (libere, garde) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut ch = dial(&addr.to_string(), None, &client_dh, &client_id)
                .await
                .unwrap();
            ch.send(b"hello dring").await.unwrap();
            let _ = garde.await;
        });

        let mut canal_serveur = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout")
            .expect("canal accepté");
        assert_eq!(canal_serveur.remote_identity(), client_pub);

        let message = tokio::time::timeout(Duration::from_secs(5), canal_serveur.receive())
            .await
            .expect("timeout")
            .expect("message");
        assert_eq!(message, b"hello dring");
        drop(libere); // le serveur a lu : le client peut fermer
    }

    #[tokio::test]
    async fn relais_complet_par_quic_avec_epinglage() {
        let (mut alice, mut bob) = linked_pair();
        let serveur = serve(
            "127.0.0.1:0",
            keys::DhKeyPair::generate(),
            keys::IdentityKeyPair::generate(),
        )
        .await
        .unwrap();
        let addr = serveur.addr.to_string();
        let empreinte_serveur = serveur.fingerprint;
        let forwarder = StdArc::new(AsyncMutex::new(crate::sync::forwarder::Forwarder::new(100)));
        tokio::spawn(serve_relay(serveur.channels, forwarder));

        // Alice dépose son enveloppe (épinglage actif, sealed sender).
        let _ = alice.send(&bob.identity(), b"via quic", 1000).unwrap();
        let mut canal_a = dial(
            &addr,
            Some(&empreinte_serveur),
            &keys::DhKeyPair::generate(),
            &keys::IdentityKeyPair::generate(),
        )
        .await
        .unwrap();
        assert_eq!(
            crate::relay::deliver_due(&mut alice, &mut canal_a, 1000)
                .await
                .unwrap(),
            1
        );

        // Bob relève : l'enveloppe arrive, expéditeur scellé.
        let mut canal_b = dial(
            &addr,
            Some(&empreinte_serveur),
            &keys::DhKeyPair::generate(),
            &keys::IdentityKeyPair::generate(),
        )
        .await
        .unwrap();
        let recues = crate::relay::relay_fetch(&mut canal_b, &bob.identity())
            .await
            .unwrap();
        assert_eq!(recues.len(), 1);
        assert_eq!(recues[0].sender, [0u8; 32]);
        bob.receive(&recues[0], 1000).unwrap();
        assert_eq!(bob.pending_messages(1000)[0].ciphertext, b"via quic");
    }

    #[tokio::test]
    async fn empreinte_non_epinglee_refusee() {
        let serveur = serve(
            "127.0.0.1:0",
            keys::DhKeyPair::generate(),
            keys::IdentityKeyPair::generate(),
        )
        .await
        .unwrap();
        let addr = serveur.addr.to_string();
        let mauvaise = [7u8; 32];
        let resultat = dial(
            &addr,
            Some(&mauvaise),
            &keys::DhKeyPair::generate(),
            &keys::IdentityKeyPair::generate(),
        )
        .await;
        assert!(resultat.is_err(), "une empreinte non épinglée doit être refusée");
    }
}
