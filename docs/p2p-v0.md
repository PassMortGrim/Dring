# P2P v2 (libp2p, feature optionnelle)

Premier jalon du pari « libp2p » du README : le moteur Dring sait
désormais s'intégrer à libp2p, sans jamais en dépendre par défaut.

## Portée

- **Format d'enveloppe** (« pure », toujours compilée,
  `core/src/p2p.rs`) : trame `0x30` = `[0x30][version][len_fil u8][fil][payload]`
  où le payload est un flux déjà chiffré du moteur (0x01/0x02/...),
  transporté opaque. Topic gossip d'un fil : `dring/v1/<fil>`.
- **Intégration libp2p** (feature `libp2p`, dépendance
  `libp2p = "0.54"` avec tokio/tcp/noise/yamux/gossipsub/macros/mdns/kad) :
  swarm TCP + Noise + Yamux, gossipsub **signé** (MessageAuthenticity
  Signed, validation Strict, dédup intégrée par MessageId
  source+séquence), découverte de pairs en LAN par mDNS avec dial
  automatique, DHT kademlia v0 (protocole /dring/kad/1.0.0, store
  mémoire), identité libp2p dérivée de la graine Ed25519 du
  moteur (même appareil -> même PeerId, testé).
- API : `swarm::build_swarm(keypair)`, `swarm::subscribe(&mut swarm,
  fil)`, `swarm::publish(&mut swarm, fil, enveloppe)`,
  `swarm::dial(&mut swarm, multiaddr)`, `swarm::listen(&mut swarm, addr)`,
  `swarm::on_event(&mut swarm, event)` (dial automatique des pairs mDNS),
  `swarm::kademlia_add_address(&mut swarm, peer_id, addr)`,
  `swarm::kademlia_bootstrap(&mut swarm)`,
  `swarm::keypair_from_seed([u8; 32])`.

## Historique

- v0 : enveloppe 0x30 + swarm gossipsub (TCP/Noise/Yamux).
- v1 : découverte de pairs en LAN par mDNS (annonces signées par
  PeerId), `swarm::dial` pour appeler un pair par multiaddr et
  `swarm::on_event` pour dialer automatiquement les pairs découverts.
- v2 : DHT kademlia v0 (protocole dédié /dring/kad/1.0.0, store
  mémoire) : bootstrap sur les pairs connus, kademlia_add_address pour
  l'amorçage manuel, swarm::listen pour servir la DHT.

## Ce qui est volontairement absent (v2)

- Rendezvous public et relais circuit : kademlia v0 ne s'amorce que
  sur les pairs connus (mDNS ou dial manuel) ; un rendezvous/relais
  public est à venir pour la découverte hors LAN.
- Bootstrap de salle : à venir ; hors LAN, la livraison dépend des
  pairs dialés manuellement ou découverts via la DHT.
- Intégration UI/mobile : la feature `libp2p` est exclue des builds
  par défaut (net seul), WASM et mobiles restent inchangés.

## Binaire de test : dring-p2p

`core/cli` fournit `dring-p2p`, un binaire de test réseau (feature
libp2p requise, donc hors WASM et mobiles) :

```text
dring-p2p [--port 4001] [--seed graine] [--fil a,b,c]
```

Lancez deux instances sur le même LAN avec des --seed différents :
elles se découvrent par mDNS, se dialent automatiquement, s'abonnent
aux fils demandés et la DHT s'amorce dès le premier pair connu. Une
ligne tapée dans une instance est publiée sur le premier fil et
s'affiche dans l'autre. Mode TEST : le payload est transmis tel quel
(transport aveugle 0x30) ; le chiffrement E2EE reste celui du moteur,
à brancher pour un usage réel.

## Confiance

Le transport gossip ne voit que des octets chiffrés (même modèle que
le relais) ; Noise libp2p protège le lien entre pairs, mais
l'authentification applicative reste celle du moteur (signatures
Ed25519 des flux). MessageAuthenticity::Signed lie chaque message
gossip au PeerId, mais un PeerId n'est pas une identité Dring
vérifiée : ne pas s'appuyer dessus pour l'attribution.
