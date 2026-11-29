# Auto-hébergement anonyme (Tor onion service)

Ce dossier contient la configuration pour exposer un serveur Dring
uniquement en tant que service onion v3 : aucune IP publique, aucun DNS.

## Étapes

1. Lancer le serveur backend sur le port 8080 (voir l'installation du README).
2. Lancer Tor avec la configuration fournie :

```bash
tor -f deploy/tor/torrc
```

3. Lire l'adresse .onion générée :

```bash
cat /var/lib/tor/dring/hostname
```

4. Côté clients (mode anonyme) : le transport Tor utilise arti (implémentation
Rust de Tor, intégrée au moteur `core/transport`). Aucun trafic ne sort du
réseau Tor, et les payloads de notification restent vides.

## Côté client (arti)

Le moteur Rust embarquera arti pour le transport onion. En attendant
l'intégration complète, un client Tor (torsocks) peut servir de relais local :

```bash
torsocks curl https://VOTRE_ADRESSE.onion/healthz
```
