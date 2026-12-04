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

## Binaire de test : dring-p2p (E2EE)

`core/cli` fournit `dring-p2p`, un binaire de test E2EE sur la couche
P2P (feature libp2p requise, donc hors WASM et mobiles) :

```text
# Alice (terminal 1) et Bob (terminal 2, autre PC du LAN possible) :
# les commandes /export et /contact se tapent DANS l'instance en
# marche (invite stdin), pas sur la ligne de commande.
dring-p2p --seed alice --port 4001
dring-p2p --seed bob --port 4002
# Puis, instances en marche (les fichiers restent sur chaque machine) :
/contact dring-p2p-bob.bundle.json    # chez Alice
/contact dring-p2p-alice.bundle.json  # chez Bob
# (/export <fichier> reste disponible pour un nom de fichier libre ;
#  après un redémarrage, refaites /contact : bundles régénérés)
```

Les bundles s'échangent par fichiers AVANT de discuter (pas
d'inconnus par défaut : propriété de sécurité du moteur). Chaque
ligne tapée est chiffrée par le moteur (X3DH + Double Ratchet, wire
SessionRequest 0x01 / Data 0x02), transportée dans l'enveloppe P2P
0x30 par gossip, déchiffrée et affichée chez le pair. L'identité du
moteur est dérivée de --seed (stable d'un lancement à l'autre) ; le
registre des contacts persiste dans dring-p2p-<seed>.state.json
(l'OPK consommée y est retirée dès la première session, les ratchets
vivent en mémoire). Les prekeys (SPK/OPK) étant régénérées à chaque
lancement, un bundle copié avant un redémarrage est périmé : chaque
instance écrit son bundle à jour dans dring-p2p-<seed>.bundle.json
au démarrage, et le registre ne recharge PAS les anciens bundles
(identités seules). Après tout redémarrage d'un côté, l'autre côté
refait /contact avec ce fichier ; le premier message échangé après
une double actualisation rétablit la session (X3DH neuf).
`--horodatage` préfixe l'affichage d'une heure UTC. Options :
--fil a,b,c, --dest <identity hex> (plusieurs contacts), --state
<fichier>. Ré-exportez les bundles pour chaque nouvelle paire
d'instances : la One-Time PreKey d'un ancien bundle peut être déjà
consommée.

## Confiance

Le transport gossip ne voit que des octets chiffrés (même modèle que
le relais) ; Noise libp2p protège le lien entre pairs, mais
l'authentification applicative reste celle du moteur (signatures
Ed25519 des flux). MessageAuthenticity::Signed lie chaque message
gossip au PeerId, mais un PeerId n'est pas une identité Dring
vérifiée : ne pas s'appuyer dessus pour l'attribution.
