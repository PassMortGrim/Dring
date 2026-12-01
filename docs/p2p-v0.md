# P2P v1 (libp2p, feature optionnelle)

Premier jalon du pari « libp2p » du README : le moteur Dring sait
désormais s'intégrer à libp2p, sans jamais en dépendre par défaut.

## Portée

- **Format d'enveloppe** (« pure », toujours compilée,
  `core/src/p2p.rs`) : trame `0x30` = `[0x30][version][len_fil u8][fil][payload]`
  où le payload est un flux déjà chiffré du moteur (0x01/0x02/...),
  transporté opaque. Topic gossip d'un fil : `dring/v1/<fil>`.
- **Intégration libp2p** (feature `libp2p`, dépendance
  `libp2p = "0.54"` avec tokio/tcp/noise/yamux/gossipsub/macros/mdns) :
  swarm TCP + Noise + Yamux, gossipsub **signé** (MessageAuthenticity
  Signed, validation Strict, dédup intégrée par MessageId
  source+séquence), découverte de pairs en LAN par mDNS (annonces
  signées par PeerId), identité libp2p dérivée de la graine Ed25519 du
  moteur (même appareil -> même PeerId, testé).
- API : `swarm::build_swarm(keypair)`, `swarm::subscribe(&mut swarm,
  fil)`, `swarm::publish(&mut swarm, fil, enveloppe)`,
  `swarm::dial(&mut swarm, multiaddr)`, `swarm::listen(&mut swarm, addr)`,
  `swarm::on_event(&mut swarm, event)` (dial automatique des pairs mDNS),
  `swarm::keypair_from_seed([u8; 32])`.

## Historique

- v0 : enveloppe 0x30 + swarm gossipsub (TCP/Noise/Yamux).
- v1 : découverte de pairs en LAN par mDNS (annonces signées par
  PeerId), `swarm::dial` pour appeler un pair par multiaddr et
  `swarm::on_event` pour dialer automatiquement les pairs découverts.

## Ce qui est volontairement absent (v1)

- Découverte hors LAN (DHT/kademlia) : à venir.
- Bootstrap de salle et relais circuit (rendezvous/Circuit Relay) :
  à venir ; hors LAN, la livraison dépend des pairs dialés manuellement.
- Intégration UI/mobile : la feature `libp2p` est exclue des builds
  par défaut (net seul), WASM et mobiles restent inchangés.

## Confiance

Le transport gossip ne voit que des octets chiffrés (même modèle que
le relais) ; Noise libp2p protège le lien entre pairs, mais
l'authentification applicative reste celle du moteur (signatures
Ed25519 des flux). MessageAuthenticity::Signed lie chaque message
gossip au PeerId, mais un PeerId n'est pas une identité Dring
vérifiée : ne pas s'appuyer dessus pour l'attribution.
