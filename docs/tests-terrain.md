# Tests terrain : Bluetooth LE et LoRa (matériel réel)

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

## Limites connues (à ce stade)

- La fragmentation applicative multi-MeshPacket (plus de 233 octets)
  n'est pas encore implémentée : seules les petites enveloppes passent.
- Le profil GATT Dring suppose un rôle périphérique côté application
  Android (pas encore implémenté) ; les scripts ci-dessus jouent le
  central.
- Les tests BLE de la CI valident la logique de cadrage et de
  réassemblage, pas la pile radio : aucun résultat CI ne remplace ce
  document.
