# MLS post-quantique : ciphersuite PQ (scope v0, implémentation v1)

Statut : IMPLÉMENTÉ et CI verte (8/8, commit 0802243, run #201 du 07/12/2026).
Scope validé par Cédric Pellet le 06/12/2026 (point 4b du plan).
Précédent : docs/mls-v0.md (fondations RFC 9420), docs/mls-v1.md (client MLS
maison), docs/pqx-v0.md (PQXDH pairwise).

## Objectif

Ajouter une ciphersuite MLS post-quantique au client MLS de core/src/mls_group.rs,
sans rien retirer à la suite classique (MLS 1.0 : X25519 + HKDF-SHA256 +
AES-256-GCM + Ed25519), conformément au draft IETF draft-ietf-mls-pq-ciphersuites :
le PQ entre par de NOUVELLES VALEURS de ciphersuite, pas par un nouveau format
de message.

## Décisions structurantes (validées)

1. Feature cargo INDÉPENDANTE `pqmls` (orthogonale à `pq` et `pqsig`) :

   ```toml
   pqmls = ["dep:ml-kem"]              # KEM ML-KEM-768 dans l'arbre
   pqmls-mldsa = ["pqmls", "pqsig"]    # + signatures hybrides Ed25519+ML-DSA
   ```

   KEM et signature sont deux axes distincts de la ciphersuite MLS : une suite
   à KEM ML-KEM peut garder des signatures Ed25519 (le draft le prévoit
   explicitement pour éviter le coût des signatures PQ). On ne couple donc
   jamais pqmls à pqsig.

2. Wire : PAS de nouveaux tags 0x24/0x25. Les trames restent 0x21 (commit),
   0x22 (welcome), 0x23 (message applicatif) ; un octet `cipher_suite` est
   ajouté au commit et au welcome (la suite du groupe y est portée), les
   messages 0x23 la déduisent de l'état du groupe (comme le GroupContext MLS).

3. Règle « deux signatures exigées » appliquée au MLS quand la suite annonce
   ML-DSA : un KeyPackage ou un commit porteur d'une clé ML-DSA doit porter
   les DEUX signatures valides ; pas de repli silencieux vers Ed25519 seul.

## Ciphersuites

| Valeur | Suite | KEM arbre | Signatures |
|-------:|-------|-----------|------------|
| 0      | classique (v1 actuelle) | X25519 HPKE | Ed25519 |
| 1      | PQ KEM seul | ML-KEM-768 (déterministe) | Ed25519 |
| 2      | PQ KEM + ML-DSA | ML-KEM-768 (déterministe) | Ed25519 + ML-DSA (deux exigées) |

AEAD et hachage inchangés dans toutes les suites : AES-256-GCM, HKDF-SHA256.

## Design technique

### Clés de nœuds ML-KEM déterministes (le cœur du problème)

L'arbre v1 dérive chaque clé publique HPKE du secret de nœud (32 o) :
`node_pk = X25519(path_expand(secret))`. Une clé ML-KEM n'est pas une image scalaire du secret, MAIS ml-kem 0.2.3 expose
`KemCore::generate_deterministic(d, z)` (crate feature `deterministic`).
Note d'implémentation : la dep `ml-kem` ne peut être déclarée qu'une fois
par Cargo.toml, donc la feature `deterministic` est activée pour toute la
crate (pq inclus). C'est sans effet : elle ne fait qu'EXPOSER
generate_deterministic, la génération `generate(&mut OsRng)` du PQXDH reste
aléatoire. Déclarer la même crate sous deux noms (`ml-kem` + `ml-kem-det`)
est refusé par cargo (run #193).

- `d` = HKDF(secret, info "dring-mls-pq-node-d"), `z` = HKDF(secret,
  info "dring-mls-pq-node-z") ;
- clé publique de nœud = ek.encode() (1184 o) ;
- le détenteur de la feuille dérive les dk de tous ses ancêtres par la
  chaîne de secrets, exactement comme en v1 : l'invariant « clés dérivables »
  est préservé, seule la fonction secret→publique change.

### Encapsulation vers un nœud (UpdatePath et welcome)

- Suite classique : HPKE base X25519 (eph 32 o, ct = AES-GCM(secret), AAD de
  niveau) — inchangé.
- Suites PQ : encapsulation ML-KEM contre l'ek du nœud destinataire
  (kem_ct 1088 o), clé de wrap = HKDF(kem_ss, info "dring-mls-pq-wrap-v1"),
  ct = AES-256-GCM(clé de wrap, secret de nœud, AAD = level_aad).
  Format d'entrée d'UpdatePath PQ : [kem_ct 1088][ct 48] par nœud destinataire.

### KeyPackage

- Champ `cipher_suite` (u8) en tête de l'encodage.
- Suite 1 : + champ `kem_pk` (1184 o). La clé HPKE X25519 (hpke_pk) reste
  encodée pour la stabilité du format, mais n'est pas utilisée en suite 1/2 :
  seul kem_pk sert aux encapsulations de l'arbre.
- Suites 2 : + `mldsa_pk` (1952 o) ; la signature Ed25519 couvre le même
  matériau qu'en v1, la signature ML-DSA (3309 o) couvre le même encodage
  ; les DEUX doivent vérifier (verify/rejette sinon).

### Commits et welcomes

- Commit : [0x21][cipher_suite u8][corps v1] ; la signature Ed25519 couvre
  le corps, la signature ML-DSA (suite 2) couvre le corps ET la signature Ed25519
  qui le précède (le blob est signé en [corps][sig_ed][sig_mldsa], la
  ML-DSA couvre [corps][sig_ed]), et suit la première.
- Welcome : [0x22][cipher_suite u8][corps chiffré vers le KeyPackage du
  nouveau membre, chiffré avec la KEM de sa suite].
- Message 0x23 : inchangé, la suite vient de l'état du groupe.

## Impacts de taille (par message)

- UpdatePath suite classique : 1 ciphertext HPKE (48 o) par nœud du chemin.
- UpdatePath PQ : 1088 + 48 = 1136 o par nœud destinataire (~23x). Pour un
  groupe de N membres, le commit passe de ~1,2 Kio à ~26 Kio + signatures.
- Welcome PQ : ~1,1 Kio + état du groupe (vs ~80 o). Acceptable pour un
  chantier de souveraineté ; optimisation différée (pas de compréhension
  du coût BLE/LoRa à ce stade, à mesurer sur matériel).

## Tests visés (réalisés : pq_suite_lifecycle, pq_mldsa_suite_lifecycle,
## pq_mldsa_rejects_forgery_and_stripping, unsupported_suite_rejected)

1. roundtrip suite 1 : new_group/join/add/remove/self_update, encrypt/decrypt.
2. roundtrip suite 2 : idem + double signature exigée.
3. forge : KeyPackage PQ sans signature ML-DSA rejeté ; commit altéré rejeté.
4. interop : un groupe suite 0 continue de fonctionner avec --features pqmls
   activé (pas de régression).
5. le welcome d'un groupe suite 1/2 échoue proprement si le KeyPackage du
   nouveau membre n'annonce pas de kem_pk.

## Hors périmètre (v0)

- Format wire RFC 9420 octet pour octet (déjà hors périmètre v1).
- Blanks partiels avec résolution complète, suppression de secrets.
- Suites hybrides KEM (X25519+ML-KEM combinés) : le draft en prévoit ;
  l'encapsulation hybride = les DEUX ciphertexts et le mélange HKDF des deux
  secrets, à ajouter en suite 3 si besoin.
- Bindings WASM/Android et intégration engine (les groupes MLS restent hors
  DringEngine à ce stade).
