# Tests terrain : matériel et réseaux réels

La CI valide la logique et la compilation ; la radio, elle, se teste
seulement sur du vrai matériel. Ce document décrit les deux protocoles
de test de Dring, reproductibles sans PC de développement (un
téléphone ou un Raspberry Pi suffit pour le BLE, un nœud Meshtastic
pour le LoRa).

## Prérequis matériels

- **BLE** : 2 appareils Android (7.0+) avec l'application Dring, ou
  1 appareil + 1 machine Linux avec Bluetooth 5 (script central
  `scripts/ble-gatt-loopback.py`, dépendance `pip install bleak`).
  Pour simuler un périphérique sans l'application : nRF Connect
  (Android) permet de créer le service GATT à la main.
- **LoRa** : 2 nœuds Meshtastic (LILYGO T-Beam, T3-S3, RAK4631...),
  configurés sur la même fréquence et le même modem preset, et une
  passerelle `meshtasticd` exposant le flux TCP (port 4403).

## Profil GATT Dring (rappel)

Défini dans `core/src/ble/native.rs` :

| Élément | UUID |
| --- | --- |
| Service | `8e6b0001-2a3d-4c5e-8f60-1a2b-3c4d-5e6f` |
| Écriture (hôte → appareil, write-without-response) | `8e6b0002-2a3d-4c5e-8f60-1a2b-3c4d-5e6f` |
| Notification (appareil → hôte) | `8e6b0003-2a3d-4c5e-8f60-1a2b-3c4d-5e6f` |
| MTU annoncé (u16 little-endian, lecture GATT) | `8e6b0004-2a3d-4c5e-8f60-1a2b-3c4d-5e6f` |

Cadrage des tranches (`core/src/ble.rs`) : chaque tranche =
`id u32 BE + total u16 BE + index u16 BE + données` (8 octets
d'en-tête), données de `mtu − 3 − 8` octets ; le MTU est borné
[20, 517] avec repli conservateur à 185. Le flux transporté reste une
enveloppe E2EE opaque : aucune clé ne circule en GATT.

### Test BLE 1 : boucle avec périphérique simulé

1. Dans nRF Connect (appareil A), créer un serveur GATT : service
   `8e6b0001-...`, caractéristiques WRITE (write-without-response),
   NOTIFY (avec CCCD) et MTU (lecture, valeur u16 LE, ex. 185).
2. Nommer l'appareil A « Dring » et démarrer la publicité.
3. Depuis l'appareil B (ou un PC Linux), lancer le script central :
   ```bash
   python3 scripts/ble-gatt-loopback.py --payload "ping dring"
   ```
4. Vérifier : MTU lu = 185, nombre de tranches écrit = 1 (payload
   court), notifications reçues et réassemblées identiques.

### Test BLE 2 : enveloppe E2EE réelle

1. Générer une enveloppe avec le moteur (client web, ou un petit
   binaire Rust utilisant `DringEngine::send` puis `to_bytes`) et la
   sauver en hexadécimal dans `enveloppe.hex`.
2. `python3 scripts/ble-gatt-loopback.py --payload-file enveloppe.hex`
3. Critères : réassemblage complet (plusieurs tranches si la taille
   dépasse `mtu − 11` octets), et déchiffrement correct côté
   périphérique après `receive`.

### Critères de réussite BLE

- Scan : le périphérique apparaît (nom « Dring ») en moins de 10 s.
- MTU : valeur annoncée lue et respectée (tranches de mtu − 11 octets).
- Réassemblage : ordre des tranches sans importance (mélanger
  volontairement en écrivant deux identifiants différents).
- Pas de fuite : rien d'autre que des enveloppes opaques en GATT.
- Portée : message reçu à 10 m avec deux murs (signal qualitatif).

## LoRa / Meshtastic

### Configuration des nœuds

- Port applicatif : `PRIVATE_APP` (256), cf. `core/src/meshtastic.rs`.
- Payload utile max : 233 octets par MeshPacket (marge de garde).
- Modem preset conseillé : LONG_FAST ; même fréquence et clés de canal
  sur tous les nœuds ; hop_limit 3 par défaut.

### Test LoRa 1 : fumée de la passerelle

1. Connecter le nœud passerelle en USB et lancer `meshtasticd` (ou un
   firmware exposant le port TCP 4403).
2. `python3 scripts/lora-gateway-smoke.py --host <ip-passerelle> --text "ping"`
3. Sur le second nœud (`meshtastic monitor` ou application), vérifier
   la réception du paquet portnum 256.

### Test LoRa 2 : enveloppe Dring de bout en bout

1. Exporter une enveloppe (`DringEngine::send` → `to_bytes`) en
   hexadécimal ; 233 octets max, sinon attendre la fragmentation
   multi-paquets (feuille de route).
2. `python3 scripts/lora-gateway-smoke.py --host <ip> --envelope enveloppe.hex --wait 30`
3. Sur le nœud distant, sauver le payload reçu en hex, le rejouer côté
   moteur (`Envelope::from_bytes` → `receive`) et vérifier le texte
   déchiffré.

### Critères de réussite LoRa

- Passerelle joignable en TCP 4403, trames longueur-préfixées u32 BE.
- Paquet de 233 octets transmis et reconstitué à l'identique (hex).
- Dédup mesh : le même id de paquet vu deux fois ne produit qu'une
  enveloppe côté moteur.
- Latence mesurée (envoi → réception), à documenter ici après mesure.

## Test P2P sur deux téléphones (Wi-Fi local)

Ce test valide la pile libp2p embarquée dans l'APK Android
(mDNS découverte + dial direct), sans aucun serveur.

### Prérequis

- Deux téléphones Android sur le même réseau Wi-Fi (pas besoin
  d'Internet, pas de relais).
- L'APK de la CI : artefact du job « Client Android (APK) »
  (github.com/PassMortGrim/Dring, onglet Actions, run vert le plus
  récent), installé sur les deux téléphones.

### Procédure

1. Lancer Dring sur les deux téléphones.
2. Sur le téléphone A : « Copier mon bundle ». Sur le téléphone B :
   « Ajouter le contact » et coller le bundle. C'est l'échange de
   bundles X3DH qui établit la session chiffrée.
3. Sur les deux téléphones : « Démarrer P2P (LAN) ». Chaque téléphone
   s'annonce en mDNS et tente le dial vers les pairs découverts.
4. Attendre l'affichage de la connexion P2P (état visible dans la
   section P2P).
5. Téléphone A : choisir le fil du contact B, écrire un message,
   « Envoyer via P2P » (trame 0x30, chiffrée X3DH + Double Ratchet).
6. Vérifier sur B : le message arrive dans le fil P2P, marqué
   [P2P]. Faire l'essai dans l'autre sens.

### Critères de réussite P2P

- Les deux téléphones se découvrent via mDNS en moins de 30 s.
- Le dial aboutit et l'état P2P passe à connecté des deux côtés.
- Un message envoyé via P2P est reçu et déchiffré sur l'autre
  téléphone, sans aucun serveur ni relais en jeu.
- Après redémarrage d'une application Android, les prekeys sont
  régénérées (la persistance moteur existe côté core, pas encore
  câblée dans l'app) : ré-échanger les bundles avant de renvoyer.
  Le CLI dring-p2p persiste en revanche son état complet
  (dring-p2p-<seed>.snapshot.json) : bundles et sessions survivent
  au redémarrage, pas besoin de ré-échanger.

## Appels audio/vidéo WebRTC (client web)

Valide le transport d'appels : signalisation sur /ws/call/<peer>-call,
ringing accept/refus/raccroché, média direct DTLS-SRTP entre navigateurs
(le serveur ne voit jamais l'audio ni la vidéo).

### Prérequis

- Le serveur Dring joignable des deux côtés (même LAN ou Internet,
  wss:// en production) : la signalisation P2P et d'appels est partagée.
- Deux navigateurs (deux machines, ou une machine + un téléphone),
  l'application web ouverte (clients/web).
- Micro autorisé au navigateur (et caméra pour l'appel vidéo).

### Procédure

1. Ouvrir l'app des deux côtés, renseigner la même signalBase.
2. Croiser les identifiants de pair : copier « Mon ID P2P » de B dans
   « Identifiant du pair distant » de A, et inversement.
3. Cliquer « Connecter » (section P2P) des deux côtés ; la
   signalisation d'appels se branchera au premier appel.
4. Sur A : « Appel audio ». B affiche « Appel entrant » ; B clique
   « Accepter ».
5. Vérifier le son dans les deux sens, « Couper le micro » d'un côté
   (l'autre n'entend plus) puis réactiver.
6. Raccrocher d'un côté : l'autre repasse à « Disponible ».
7. Refaire avec « Appel vidéo » : vignette distante + aperçu local,
   « Couper la caméra », puis raccrocher.
8. Refus : lancer un appel, « Refuser » côté B ; A voit l'appel se
   terminer. Pendant un appel actif, un nouvel appel entrant est
   refusé implicitement (pas de double appel en v1).

### Critères de réussite appels

- L'état passe par Appel en cours / Appel entrant / En communication
  des deux côtés, et revient à Disponible après raccroché ou refus.
- Le flux distant est audible (audio) et visible (vidéo) en direct,
  sans rechargement de page.
- Mute micro et coupe caméra sont immédiats et réversibles.
- Aucun média ne transite par le serveur (DTLS-SRTP direct) : une
  capture côté serveur ne montre que la signalisation JSON.
- Après refus ou raccroché, l'appel suivant fonctionne sans
  recharger la page (tracks stoppés, connexion nettoyée).

## Wi-Fi Direct sur deux téléphones (sans Internet ni box)

Valide le transport WifiDirectTransport de l'APK : découverte des
pairs, groupe Wi-Fi Direct, socket TCP tcp/4002, enveloppes E2EE une
par ligne. Aucun réseau existant requis.

### Prérequis

- Deux téléphones Android avec le Wi-Fi activé (données mobiles
  inutiles, box inutile).
- L'APK de la CI incluant le transport Wi-Fi Direct (run vert le
  plus récent du job « Client Android (APK) »).

### Procédure

1. Échanger les bundles (« Copier mon bundle » / « Ajouter le
   contact ») comme pour le test P2P LAN ci-dessus.
2. Sur les deux téléphones : « Démarrer Wi-Fi Direct ». Accorder la
   permission « Appareils à proximité » (Android 13+) ou la
   localisation (Android 12 et avant).
3. Les pairs découverts s'affichent dans le journal ; chaque
   téléphone se connecte au premier pair trouvé (ou au nom saisi
   dans le champ). Accepter l'invitation si Android en affiche une.
4. Attendre « Groupe formé » : le propriétaire du groupe écoute
   tcp/4002, l'autre s'y connecte (réessais ~20 s).
5. Téléphone A : « Envoyer via Wi-Fi Direct ». Vérifier sur B la
   ligne [Wi-Fi Direct] Reçu de …, puis faire l'essai inverse.
6. « Arrêter Wi-Fi Direct » des deux côtés, puis recommencer : la
   reconnexion doit fonctionner sans redémarrer l'app.

### Critères de réussite Wi-Fi Direct

- Découverte mutuelle en moins de 60 s (découvertes lancées ensemble).
- Groupe formé et liaison tcp/4002 établie des deux côtés.
- Message reçu et déchiffré sur l'autre téléphone dans les deux
  sens, sans aucun réseau ni serveur.
- Arrêt propre : aucun crash, redémarrage immédiat possible.
- Wi-Fi seul (sans box, sans données mobiles) : tout fonctionne ;
  les clés restent locales, la socket ne porte que des enveloppes
  opaques.

## Fédération de deux relais (NATS)

Valide le transfert serveur-à-serveur : une enveloppe déposée sur le
relais de l'expéditeur rejoint le relais d'accueil du destinataire,
sans annuaire central. Contenu opaque de bout en bout.

### Prérequis

- nats-server installé (NATS_BIN si le binaire a un autre nom) et
  python3 (stdlib uniquement) ; Go pour compiler le serveur
  (SKIP_BUILD=1 + DRING_BIN pour réutiliser un binaire déjà prêt).

### Procédure

1. Lancer le script de fumée :
   python3 scripts/federation-smoke.py
2. Le script démarre nats-server + deux relais (stores mémoire,
   ports 18081/18082), puis vérifie : relevé d'une identité X sur le
   relais B (annonce d'hébergement), dépôt pour X sur le relais A
   (transfert ciblé), livraison chez B ; puis dépôt d'une enveloppe
   pour une identité inconnue chez A (rangée localement).
3. Sur un déploiement réel (deux relais, un broker partagé) :
   le client web de l'expéditeur pointe le relais A, celui du
   destinataire le relais B ; un message envoyé via le relais A
   arrive chez le destinataire relevé sur B.

### Critères de réussite fédération

- Le script se termine par « FUMÉE FÉDÉRATION : OK » (code 0).
- L'enveloppe déposée sur A pour une identité hébergée par B n'est
  pas rangée sur A (transfert ciblé, pas de double résidence).
- À froid (annonce manquée), la diffusion de secours est livrée chez
  B (test unitaire TestFederationDiffusionAFroid).
- Les logs des relais ne contiennent ni identité ni contenu : un
  grep des identités de test dans les logs ne donne rien.
- DRING_FEDERATION=0 sur un relais : il fonctionne isolément,
  comportement inchangé.

## Limites connues (à ce stade)

- La fragmentation applicative multi-MeshPacket (plus de 233 octets)
  n'est pas encore implémentée : seules les petites enveloppes passent.
- Le profil GATT Dring suppose un rôle périphérique côté application
  Android (pas encore implémenté) ; les scripts ci-dessus jouent le
  central.
- Les tests BLE de la CI valident la logique de cadrage et de
  réassemblage, pas la pile radio : aucun résultat CI ne remplace ce
  document.
- Appels WebRTC v1 : pas de serveur TURN ; si le NAT des deux côtés
  empêche le perçage STUN, l'appel échoue (média direct uniquement).
  Pas de file d'attente d'appels : refus implicite si occupé.
- Wi-Fi Direct v1 : un seul pair à la fois, pas de service DNS-SD
  (découverte par simple scan) ; sous Android 11 et avant, les
  services de localisation doivent être activés pour découvrir.
- Fédération v1 : NATS cœur (at-most-once), copie locale conservée
  en filet de sécurité ; limites assumées détaillées dans
  docs/federation.md.
