# Pont Matrix v0

Interopérabilité Dring <-> Matrix, première brique (v0) : le pont
republie les messages texte Dring dans une salle Matrix et reverse les
messages Matrix entrants au monde Dring. Cible affichée du README (SDK
Rust Matrix pour un pont E2EE complet) : le v0 ci-dessous est
volontairement minimal, sans dépendance, et déjà testé de bout en bout
en CI.

## Portée v0

- Texte uniquement (`m.room.message` de type `m.text`) : médias,
  réactions, réponses et édition sont ignorés proprement.
- Une salle Matrix par fil Dring ; le fil par défaut est configurable.
- Écho local filtré (le bot n'achemine pas ses propres envois),
  déduplication par `event_id`, envois idempotents par `txn_id`.
- Pont **non chiffré côté Matrix** (comme tout pont simple) : le bot
  voit le texte en clair dans la salle ; le tronçon Dring reste E2EE
  (Double Ratchet/X3DH) jusqu'au pont. Le pont E2EE (SDK Rust Matrix)
  est la suite visée.

## Correspondance des messages

| Dring | Matrix |
| --- | --- |
| Texte | `m.room.message` / `m.text` (`body`) |
| Fil (thread) | salle Matrix + champ `dev.dring.thread` |
| Auteur (pseudonyme Dring) | champ `dev.dring.sender` (MXID de secours) |
| Horodatage | `origin_server_ts` |

Les champs `dev.dring.*` voyagent dans le contenu de l'événement : un
pont Dring distant restaure le fil et l'auteur réels sans dépendre des
MXID Matrix.

## Code et CLI

- Bibliothèque : `backend/internal/bridge/matrix` (client minimal
  whoami/join/send/sync + Bridge, tests httptest, aucune dépendance).
- Binaire : `backend/cmd/dring-matrix-bridge`.

```bash
# Lancement (bot Matrix dédié recommandé, jeton révocable)
DRING_MATRIX_HOMESERVER=https://matrix.exemple.fr \
DRING_MATRIX_TOKEN=... \
DRING_MATRIX_ROOM='!salon:matrix.exemple.fr' \
DRING_BRIDGE_ADDR=:8081 \
go run ./cmd/dring-matrix-bridge
```

Endpoints locaux :

- `POST /bridge/out` : `{"thread","sender","text"}` -> salle Matrix
  (`thread` vide = salle par défaut) ; renvoie `{"event_id"}`.
- `GET /bridge/health` : `{"self","room","since"}`.

## Branchement serveur (webhook entrant)

Le serveur Dring expose une boîte à messages dédiée au pont
(`backend/internal/bridge`), distincte des enveloppes E2EE :

- `POST /api/v1/bridge/envelopes` : le pont dépose un message
  entrant ; auth par secret partagé `X-Dring-Bridge-Secret`
  (`DRING_BRIDGE_SECRET`, comparaison en temps constant) ;
  déduplication par (destinataire, `event_id`), quota par appareil,
  purge au TTL applicatif (RGPD). Store mémoire ou PostgreSQL
  (`DRING_RELAY_STORE`, table `bridge_messages`).
- `GET /api/v1/bridge/messages` : l'appareil Dring récupère sa
  boîte avec son authentification habituelle ; la remise vide la boîte.

Côté pont, trois variables suffisent :

```bash
DRING_BRIDGE_WEBHOOK_URL=https://dring.exemple.fr/api/v1/bridge/envelopes
DRING_BRIDGE_WEBHOOK_SECRET=...
DRING_BRIDGE_DEVICE_ID=appareil-de-l-utilisateur
```

Sens de lecture du modèle de confiance : un message venant de Matrix
est en clair au niveau du pont et du serveur (il n'a jamais été chiffré
par le ratchet Dring, puisque son auteur n'est pas un appareil Dring).
Les messages Dring <-> Dring restent intégralement E2EE et n'empruntent
jamais cette boîte.

## Limites connues et suite

- Sortant (Dring -> Matrix) : reste piloté par l'utilisateur via
  `POST /bridge/out` du CLI ; l'automatisation côté client
  (bouton « pont » par conversation) est à faire.
- Médias : réutiliser le transfert de fichiers E2EE du moteur
  (chunking 48 Kio) plutôt que `m.image`/`m.file` côté Matrix.
- E2EE Matrix (SDK Rust Matrix, vérification d'appareils) : cible V1 ;
  MLS (RFC 9420) reste à l'étude pour les grands groupes.
- Pas d'état persistant du pont (position `next_batch` en mémoire) :
  une reprise repart du flux courant, sans double livraison.

## Modèle de confiance

Le pont est un point de confiance explicite : il voit les messages en
clair du côté Matrix (necessaire pour un pont sans E2EE Matrix) et ne
participe pas au ratchet Dring. Cohérent avec docs/modele-menace.md :
la surface d'attaque ajoutée est celle du homeserver et du bot de pont ;
le jeton du bot doit être révocable et dédié.
