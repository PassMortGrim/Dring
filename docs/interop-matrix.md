# Pont Matrix v1

Interopérabilité Dring <-> Matrix. Le v0 couvrait le texte ; le v1
ajoute les médias (m.image/m.file/m.audio/m.video) : téléversement
vers mxc:// côté sortant, téléchargement borné (8 Mio) côté entrant,
livraison au serveur Dring en base64 dans l'enveloppe. Cible affichée
du README (SDK Rust Matrix pour un pont E2EE complet) : le pont reste
volontairement sans dépendance et testé de bout en bout en CI.

## Portée v1

- Texte et médias (`m.room.message` de type `m.text`, `m.image`,
  `m.file`, `m.audio`, `m.video`) ; réactions, réponses et édition
  sont ignorés proprement.
- Une salle Matrix par fil Dring ; le fil par défaut est configurable.
- Écho local filtré (le bot n'achemine pas ses propres envois),
  déduplication par `event_id`, envois idempotents par `txn_id`.
- Médias bornés `matrix.MaxMediaBytes` = 8 Mio (aligné sur la borne
  de fichiers du moteur), vérifiée au téléversement, au
  téléchargement et à la réception du webhook.
- Pont **non chiffré côté Matrix** (comme tout pont simple) : le bot
  voit texte et médias en clair dans la salle ; le tronçon Dring
  reste E2EE (Double Ratchet/X3DH) jusqu'au pont. Le pont E2EE (SDK
  Rust Matrix) est la suite visée.

## Correspondance des messages

| Dring | Matrix |
| --- | --- |
| Texte | `m.room.message` / `m.text` (`body`) |
| Média | `m.image`/`m.file`/`m.audio`/`m.video` + `url` (mxc) + `info` |
| Fil (thread) | salle Matrix + champ `dev.dring.thread` |
| Auteur (pseudonyme Dring) | champ `dev.dring.sender` (MXID de secours) |
| Horodatage | `origin_server_ts` |

Les champs `dev.dring.*` voyagent dans le contenu de l'événement : un
pont Dring distant restaure le fil et l'auteur réels sans dépendre des
MXID Matrix.

## Circuit d'un média

- **Matrix -> Dring** : le pont télécharge le mxc (borne 8 Mio,
  timeout 30 s) puis livre l'enveloppe au serveur avec les octets en
  base64 (`media` : mime, name, size, data). L'appareil Dring récupère
  la boîte et re-chiffre le média vers ses contacts via le chunking
  E2EE du moteur (48 Kio par morceau).
- **Dring -> Matrix** : `POST /bridge/out` avec
  `media: {name, mime, data}` (base64, 8 Mio max) ; le pont
  téléverse le contenu (`mxc://`) puis dépose l'événement
  m.image/m.audio/m.video/m.file avec `info` (mimetype, size).

## Code et CLI

- Bibliothèque : `backend/internal/bridge/matrix` (client minimal
  whoami/join/send/send_media/download/sync + Bridge, tests httptest,
  aucune dépendance).
- Binaire : `backend/cmd/dring-matrix-bridge`.

```bash
# Lancement (bot Matrix dédié recommandé, jeton révocable)
DRING_MATRIX_HOMESERVER=https://matrix.exemple.fr \\
DRING_MATRIX_TOKEN=... \\
DRING_MATRIX_ROOM='!salon:matrix.exemple.fr' \\
DRING_BRIDGE_ADDR=:8081 \\
go run ./cmd/dring-matrix-bridge
```

Endpoints locaux :

- `POST /bridge/out` : `{"thread","sender","text"}` ou
  `{"thread","sender","text","media":{"name","mime","data"}}` ->
  salle Matrix (`thread` vide = salle par défaut) ; renvoie
  `{"event_id"}`.
- `GET /bridge/health` : `{"self","room","since"}`.

## Branchement serveur (webhook entrant)

Le serveur Dring expose une boîte à messages dédiée au pont
(`backend/internal/bridge`), distincte des enveloppes E2EE :

- `POST /api/v1/bridge/envelopes` : le pont dépose un message
  entrant (texte et/ou média) ; auth par secret partagé
  `X-Dring-Bridge-Secret` (`DRING_BRIDGE_SECRET`, comparaison en temps
  constant) ; déduplication par (destinataire, `event_id`), quota par
  appareil, purge au TTL applicatif (RGPD). Store mémoire ou
  PostgreSQL (`DRING_RELAY_STORE`, table `bridge_messages`, colonne
  `media` en JSONB).
- `GET /api/v1/bridge/messages` : l'appareil Dring récupère sa
  boîte avec son authentification habituelle ; la remise vide la
  boîte ; le média éventuel repart en base64.

Côté pont, trois variables suffisent :

```bash
DRING_BRIDGE_WEBHOOK_URL=https://dring.exemple.fr/api/v1/bridge/envelopes
DRING_BRIDGE_WEBHOOK_SECRET=...
DRING_BRIDGE_DEVICE_ID=appareil-de-l-utilisateur
```

Sens de lecture du modèle de confiance : un message venant de Matrix
est en clair au niveau du pont et du serveur (il n'a jamais été
chiffré par le ratchet Dring, puisque son auteur n'est pas un appareil
Dring). Les messages Dring <-> Dring restent intégralement E2EE et
n'empruntent jamais cette boîte.

## Limites connues et suite

- Sortant (Dring -> Matrix) : reste piloté par l'utilisateur via
  `POST /bridge/out` du CLI ; l'automatisation côté client
  (bouton « pont » par conversation) est à faire.
- E2EE Matrix (SDK Rust Matrix, vérification d'appareils) : cible
  V1 ; MLS (RFC 9420) reste à l'étude pour les grands groupes.
- Pas d'état persistant du pont (position `next_batch` en mémoire) :
  une reprise repart du flux courant, sans double livraison.

## Modèle de confiance

Le pont est un point de confiance explicite : il voit les messages en
clair du côté Matrix (nécessaire pour un pont sans E2EE Matrix) et ne
participe pas au ratchet Dring. Les médias transitent en clair dans la
salle Matrix : ne pontifier que des salles de confiance, et préférer
le chemin E2EE natif pour les fichiers sensibles. Cohérent avec
docs/modele-menace.md : la surface d'attaque ajoutée est celle du
homeserver et du bot de pont ; le jeton du bot doit être révocable et
dédié.
