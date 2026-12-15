# QUIC v0 : transport moderne pour le relais et le P2P

## Pourquoi QUIC

- Établissement rapide (1 RTT ; 0-RTT avec reprise TLS en roadmap),
  multiplexage de flux sans blocage d'un flux sur l'autre, migration de
  connexion sans perte quand l'appareil change de réseau (Wi-Fi vers
  cellulaire), chiffrement TLS 1.3 natif du transport.
- Cibles : le relais auto-hébergé (TCP Noise et WebSocket restent
  supportés en parallèle) et le P2P LAN (QUIC libp2p activé en plus de
  TCP).

## Côté core Rust (feature `quic`, quinn)

- `transport/quic.rs` : serveur QUIC + client. Un flux bidirectionnel
  porte un canal Noise (`channel.rs`) : parité exacte avec TCP, le
  protocole relais (`relay.rs`) s'y retrouve sans une ligne changée.
- TLS 1.3 : certificat auto-signé généré au démarrage (rcgen). Le serveur
  publie l'empreinte SHA-256 du certificat à épingler côté client (même
  philosophie que l'épinglage Noise du relais WebSocket). Sans épinglage,
  le certificat est accepté : le canal Noise mutuellement authentifié
  reste le garde-fou (un intermédiaire ne peut pas lire, seulement
  relayer à son insu).
- `serve()` expose l'adresse locale réelle, l'empreinte et le récepteur
  des canaux acceptés (`serve_relay` inchangé).

## P2P libp2p

- Feature libp2p `quic` activée et `.with_quic()` dans `build_swarm` :
  les pairs s'annoncent en QUIC et TCP (multiaddr /quic-v1), le dial
  automatique négocie le meilleur transport commun. Multiplexage et
  migration de connexion gratuits pour le LAN.

## Suite (roadmap)

- Backend Go : listener QUIC (quic-go) parlant le même protocole
  (Noise [0x20] puis 0x10-0x12) pour les clients Android/CLI.
- Android : transport QUIC dans le binding relais (quinn via cargo-ndk).
- 0-RTT : stockage des tickets de session TLS côté client (reprise), avec
  garde-fou anti-rejeu : le 0-RTT sera réservé au Fetch (idempotent), le
  Put restera 1-RTT.
- Web : WebTransport à étudier (pas de QUIC brut dans les navigateurs).

## Tests

`cargo test --all-features` couvre : aller-retour QUIC+Noise (dial/serve),
protocole relais complet par-dessus QUIC avec épinglage, refus d'une
empreinte non épinglée.
