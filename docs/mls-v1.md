# MLS v1 : client de groupe (arbre signée, commits, welcomes)

Suite de [mls-v0.md](mls-v0.md) : le module `core/src/mls_group.rs` passe
des fondations à un **client MLS v1 utilisable**, testé de bout en bout.

## Mécanique

- **KeyPackage signé** : chaque membre publie (identité Ed25519, clé HPKE
  X25519 de feuille), le tout signé par l'identité. Vérifié à l'entrée
  dans le groupe et à chaque commit.
- **Arbre à secrets dérivés** : le secret d'un parent se déduit du secret
  de l'enfant (HKDF), la clé publique d'un nœud se déduit de son secret.
  Les membres ne connaissent que leur feuille et les ancêtres appris en
  appliquant les commits.
- **Commit + UpdatePath** : toute mutation (ajout, retrait, renouvellement)
  passe par un commit signé du responsable, avec un nouveau chemin de
  secrets chiffré en HPKE vers la résolution de chaque copath. Chaque
  membre décrypte exactement le niveau qui le concerne (son ancêtre, ou sa
  propre feuille si les nœuds intermédiaires sont vides), dérive la chaîne
  jusqu'à la racine et converge vers le même secret de racine.
- **Welcome** : le nouveau membre reçoit (HPKE vers son KeyPackage)
  l'instantané du groupe : identifiant, époque, arbre public, secret
  d'initialisation.
- **Époques** : secret de racine -> nouveau secret d'initialisation
  (HKDF-Extract) -> secrets d'époque (v0). Les messages de groupe sont
  chiffrés AES-256-GCM avec `encryption_secret`, nonce dérivé par
  séquence, AAD = en-tête, signature Ed25519 de l'expéditeur.
- **Retrait** : feuille vidée + renouvellement du signataire ; les
  messages de l)ex-membre sont rejetés (mauvaise époque, puis feuille
  inconnue).

## Tests (cargo test -p dring-core, module mls_group)

Cycle complet à 3 puis 4 membres : création, welcomes, messages croisés,
ajout, renouvellement, rejet d'un message d'ancienne époque, retrait,
rejet des messages de l'ex-membre ; rejet d'un commit à signature
altérée, d'un KeyPackage forgé, d'un vieux commit rejoué ; groupe plein
et membre en double.

## Limites v1 (prochaines étapes)

- Format wire maison (0x21/0x22/0x23), pas encore le codage RFC 9420
  octet pour octet ;
- capacité fixe (les ajouts réutilisent les feuilles vides, pas de
  doublement d'arbre) ;
- pas de dedup des séquences, pas de confirmation d)époque (membership
  tag) ;
- retrait : la feuille est vidée mais les parents gardent leurs clés
  (la résolution côté secret n'est pas blanchie) ;
- transport : les commits/welcomes sont des blobs que l)hôte distribue
  (par exemple dans les sessions pairwise Dring existantes).
