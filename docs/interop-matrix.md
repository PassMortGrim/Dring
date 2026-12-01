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

## Limites connues et suite

- Branchement au serveur Dring (webhook entrant vers
  `internal/message`) : à câbler côté serveur.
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
