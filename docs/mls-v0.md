# MLS v0 : fondations (RFC 9420)

## Périmètre

Le point 5 du plan Dring pose les **fondations MLS**, pas un client MLS
complet. Le module `core/src/mls.rs` fournit, testé séparément du moteur :

1. **Mathématique d'arbre (§5.2)** : feuilles, chemins directs, copaths sur
   un arbre binaire complet (feuilles en puissance de 2). Invariants testés
   pour 1, 2, 4, 8, 32 et 128 feuilles.
2. **HPKE mode base (RFC 9180)** avec la suite obligatoire de MLS :
   X25519 + HKDF-SHA256 + AES-256-GCM. `hpke_seal`/`hpke_open` avec
   encapsulation, AAD, rejet des clés basses (`was_contributory`).
   Uniquement des bibliothèques auditées (RustCrypto, dalek) : aucune
   primitive maison.
3. **Chaîne de secrets d'époque (§8.4)** : `ExpandWithLabel`/
   `DeriveSecret` "MLS 1.0", secrets d'époque (encryption, exporter,
   authentication, confirmation, membership) et secret d'initialisation de
   l'époque suivante.

## Ce qui n'est PAS fait (prochaines étapes MLS)

- Ratchet tree signée (LeafNode/UpdatePath, credentials) ;
- commits / welcomes / propositions (ajout, retrait, mise à jour de clés) ;
- chiffrement des messages de groupe via `encryption_secret` (le E2EE
  pair-à-pair X3DH + Double Ratchet reste la voie principale du moteur) ;
- alignement de la disposition d'arbre sur la codification exacte
  « array » du RFC 9420 §5.2.

## Tests

`cargo test -p dring-core` : invariants d'arbre, round-trip HPKE, rejet
d'une mauvaise clé ou d'un AAD différent, dérivation d'époque
déterministe et distincte par contexte, chaîne d'époques qui avance.
