# Fédération serveur-à-serveur (NATS)

## Pourquoi

Chaque relais Dring est autonome : store-and-forward, boîtes aux lettres
PostgreSQL, aucun compte. La fédération permet à l'expéditeur et au
destinataire d'utiliser deux relais différents (communautés, auto-hébergement
distincts) sans annuaire central ni compte partagé : l'enveloppe rejoint le
relais d'accueil du destinataire.

## Principe (v1)

- « Qui relève ici habite ici » : à chaque RelayFetch (0x11), le relais
  enregistre l'identité comme locale et l'annonce aux pairs (annonce
  rafraîchie au plus une fois par heure par identité, TTL de route 7 jours).
- Dépôt (RelayPut 0x10) :
  - destinataire annoncé par un pair : transfert ciblé sur le sujet dédié
    du pair (dring.fed.env.<relayId>) ;
  - destinataire local ou inconnu : enveloppe rangée localement ; si le
    destinataire est inconnu, copie de secours sur le sujet de diffusion :
    seuls les relais qui hébergent le destinataire l'acceptent ;
  - une enveloppe ne traverse jamais deux relais (un saut max, pas de
    rebouclage).
- Le contenu reste opaque de bout en bout : E2EE (X3DH + Double Ratchet)
  et sealed sender. Aucune identité n'est journalisée dans les logs.

## Sujets et formats

- `dring.fed.home.v1` : JSON `{relayId, identity, expiresAt}` — annonce
  d'hébergement (identity = hex 64 de la clé Ed25519).
- `dring.fed.env.<relayId>` : enveloppe binaire (format ToBytes du core,
  92 octets d'en-tête + charge) précédée de `<relayId source>\x00`.
- `dring.fed.env.bcast.v1` : même format, diffusion à tous les pairs.

## Configuration

- `DRING_NATS_URL` (défaut `nats://localhost:4222`) : broker partagé
  par la fédération (leaf nodes recommandés entre sites).
- `DRING_FEDERATION=0` : relais autonome (fédération désactivée).
- `DRING_FED_ID` : identifiant stable du relais dans la fédération
  (généré au démarrage si vide).

## Limites v1 (assumées)

- NATS cœur : at-most-once ; la copie locale chez le relais de l'expéditeur
  reste en place en filet de sécurité (purge au TTL applicatif). JetStream
  (livraison durable, files par relais) est la suite naturelle.
- Fédération de confiance : les pairs voient passer les enveloppes opaques
  en transit (jamais le contenu, jamais l'expéditeur, scellé). Utiliser TLS
  sur le broker (`tls://`) en production.
- Les annonces d'hébergement révèlent aux pairs où relève une identité :
  c'est le prix d'un routage sans annuaire central ; la surface est limitée
  aux opérateurs des relais de la même fédération.

## Tests

`go test ./backend/internal/relay/` couvre : transfert ciblé après annonce,
diffusion à froid, absence de rebouclage (un saut max), expiration des
routes, fonctionnement dégradé sans fédération, ignorance de ses propres
messages.
