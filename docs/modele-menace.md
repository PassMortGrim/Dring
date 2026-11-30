# <!-- run 82 : relance CI (échec réseau de la run 81) -->
# Modèle de menace

## Menaces couvertes et parades

| Menace | Parade | Limites |
|---|---|---|
| Interception du transport | TLS 1.3 + pinning, ou Tor onion services, ou P2P direct | - |
| Serveur compromis | enveloppes chiffrées opaques, sealed sender, clés jamais sur le serveur | métadonnées résiduelles (destinataire, volume) |
| Compromission de l'appareil client | stockage SQLCipher, clés en Secure Enclave / Keystore | E2EE inopérant si l'appareil est infecté |
| Replay | nonce unique (96 bits) par enveloppe, index unique en base | - |
| Énumération des comptes | pas de recherche par numéro, réponses temporisées | - |
| SIM swap (identité vérifiée) | délai 24 h, alerte multi-appareils, phrase de récupération locale | - |
| Analyse du graphe social | pas de table de contacts côté serveur, timestamps arrondis | trafic timing atténuable (padding, batching) |
| Bots et démarchage (identité vérifiée) | Trust Score sans accès au contenu, friction adaptative | faux positifs, contestation sous 48 h |

## Règles d'or

- Aucune primitive cryptographique maison : libsignal, RustCrypto, Noise uniquement.
- Le chiffrement E2EE n'est jamais désactivable : aucun mode « en clair » n'existe dans le code.
- Les logs ne contiennent jamais : contenu de message, numéro, IP en clair, graphe social.
- Audits indépendants : tests cryptographiques et de protocoles intégrés au dépôt (CI).

## À valider

- Revue cryptographique externe du ratchet et de l'établissement de session.
- DPIA complète avant tout lancement public (voir rgpd-dpia.md).
