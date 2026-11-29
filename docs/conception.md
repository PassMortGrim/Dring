# Dossier de conception

Dring est une messagerie E2EE décentralisée, capable de fonctionner avec ou sans serveur,
avec ou sans Internet. Ce dossier résume les décisions de conception ; le document de
référence historique (PRD, architecture, RGPD, roadmap) était contenu dans les annexes
du dépôt, désormais intégrées au [README](../README.md).

## Principes directeurs

1. **Chiffrement forcé** : aucune communication n'existe en clair, côté client comme serveur.
2. **Transports interchangeables** : Internet (TLS), Tor (onion), P2P local (libp2p), LoRa (Meshtastic).
3. **Asynchrone** : boîtes aux lettres chiffrées (store-and-forward), remise différée garantie.
4. **Métadonnées minimales** : sealed sender, padding, timestamps arrondis, pas de graphe social.
5. **Souveraineté** : auto-hébergement un binaire + Docker, fédération optionnelle, aucun serveur officiel.

## Documents

- [Modele de menace](modele-menace.md)
- [RGPD et DPIA](rgpd-dpia.md)

## Choix d'identite

Deux niveaux, réconciliant anonymat et anti-arnaque :

| Niveau | Donnée | Usage |
|---|---|---|
| Pseudonyme (inspiré SimpleX) | clé publique Ed25519 uniquement | anonymat, contact par lien/QR |
| Vérifiée | numéro haché Argon2id, jamais exposé | anti-arnaque, Trust Score |
