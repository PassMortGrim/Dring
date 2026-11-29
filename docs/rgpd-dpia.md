# RGPD et DPIA

## Données et durées de conservation

| Donnée | Finalité | Base légale (à valider) | Conservation |
|---|---|---|---|
| Clé publique d'identité | E2EE | Exécution du contrat | Durée du compte |
| Numéro haché (Argon2id, identité vérifiée uniquement) | Anti-arnaque | Exécution du contrat | Durée du compte + 1 an |
| Pseudonyme optionnel | Identification sociale | Consentement | Durée du compte |
| IP hashée | Sécurité, anti-abus | Intérêt légitime (à valider) | 7 jours |
| Enveloppes chiffrées | Store-and-forward | Exécution du contrat | 30 jours max si non délivrées |
| Métadonnées d'appels | Sécurité | Intérêt légitime (à valider) | 7 jours (purge automatique) |
| Signalements | Modération | Intérêt légitime (à valider) | 6 mois après résolution |

## Implémentations en place

- Purge automatique des enveloppes expirées et des métadonnées d'appels à J+7
  (package `purge` du backend).
- Numéro jamais stocké ni loggué en clair ; logger structuré sans données personnelles.
- Identité pseudonyme disponible : aucun numéro collecté si l'utilisateur ne veut pas
  de fonction anti-arnaque.

## DPIA : points à traiter avant lancement

1. Base légale du Trust Score (test d'équilibrage, contestabilité).
2. Transferts hors UE des notifications (APNs/FCM) : SCCs, payloads vides,
   alternative UnifiedPush/Ntfy sur Android.
3. Registre des traitements complet, DPO désigné.
4. Violation de données : notification CNIL sous 72 h (procédure à documenter).

> Ces points doivent être validés par un juriste RGPD et un expert ANSSI.
