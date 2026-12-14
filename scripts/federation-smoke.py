#!/usr/bin/env python3
"""Fumée de la fédération serveur-à-serveur Dring (NATS).

Démarre un nats-server et deux serveurs Dring (boîtes mémoire, sans
PostgreSQL), puis vérifie de bout en bout le protocole relais 0x10-0x12
sur WebSocket :
  1. relevé d'une identité X sur le relais B (annonce d'hébergement) ;
  2. dépôt d'une enveloppe pour X sur le relais A -> transfert ciblé ;
  3. relevé de X sur B -> l'enveloppe est livrée ;
  4. dépôt d'une enveloppe pour une identité inconnue Z sur A ->
     rangée localement, livrée au relevé local.
Aucune dépendance hors stdlib. Arrête tout ce qu'il a démarré.

Usage : python3 scripts/federation-smoke.py
Variables : NATS_BIN (défaut nats-server), DRING_BIN (binaire serveur
pré-compilé), SKIP_BUILD=1 (ne pas recompiler).
"""

import base64
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

HOTE = "127.0.0.1"
PORT_NATS = 14222
PORT_A = 18081
PORT_B = 18082


def log(msg):
    print("[fumée] " + msg, flush=True)


def healthz(port, delai=15.0):
    fin = time.time() + delai
    while time.time() < fin:
        try:
            with urllib.request.urlopen(
                "http://" + HOTE + ":" + str(port) + "/healthz", timeout=1
            ) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


class WsClient:
    """Client WebSocket minimal (trames binaires, stdlib uniquement)."""

    def __init__(self, port, chemin="/ws/relay"):
        self.sock = socket.create_connection((HOTE, port), timeout=5)
        self.buffer = b""
        cle = base64.b64encode(os.urandom(16)).decode()
        requete = (
            "GET " + chemin + " HTTP/1.1\r\n"
            "Host: " + HOTE + ":" + str(port) + "\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: " + cle + "\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(requete.encode())
        reponse = self._lire_jusqua(b"\r\n\r\n").decode("latin-1")
        premiere = reponse.split("\r\n")[0]
        if " 101 " not in premiere + " ":
            raise RuntimeError("handshake WebSocket refusé : " + premiere[:120])

    def _lire_jusqua(self, fin):
        donnees = self.buffer
        while fin not in donnees:
            morceau = self.sock.recv(4096)
            if not morceau:
                raise RuntimeError("connexion fermée pendant le handshake")
            donnees += morceau
        i = donnees.index(fin) + len(fin)
        self.buffer = donnees[i:]
        return donnees[:i]

    def _lire(self, n):
        morceaux = self.buffer
        self.buffer = b""
        while len(morceaux) < n:
            m = self.sock.recv(n - len(morceaux))
            if not m:
                raise RuntimeError("connexion fermée")
            morceaux += m
        if len(morceaux) > n:
            self.buffer = morceaux[n:]
            morceaux = morceaux[:n]
        return morceaux

    def envoyer_binaire(self, donnees):
        en_tete = bytearray([0x82])  # FIN + opcode binaire
        n = len(donnees)
        if n < 126:
            en_tete.append(0x80 | n)
        elif n < 65536:
            en_tete.append(0x80 | 126)
            en_tete += struct.pack(">H", n)
        else:
            en_tete.append(0x80 | 127)
            en_tete += struct.pack(">Q", n)
        masque = os.urandom(4)
        en_tete += masque
        masquees = bytes(b ^ masque[i % 4] for i, b in enumerate(donnees))
        self.sock.sendall(bytes(en_tete) + masquees)

    def recevoir(self, timeout=5.0):
        self.sock.settimeout(timeout)
        b1 = self._lire(1)[0]
        b2 = self._lire(1)[0]
        opcode = b1 & 0x0F
        longueur = b2 & 0x7F
        if longueur == 126:
            longueur = struct.unpack(">H", self._lire(2))[0]
        elif longueur == 127:
            longueur = struct.unpack(">Q", self._lire(8))[0]
        if b2 & 0x80:
            self._lire(4)  # masque serveur (non conforme) : on le consomme
        charge = self._lire(longueur) if longueur else b""
        if opcode == 0x8:
            raise RuntimeError("fermeture WebSocket par le serveur")
        if opcode in (0x9, 0xA):  # ping/pong : passer
            return self.recevoir(timeout)
        return charge

    def fermer(self):
        try:
            self.sock.close()
        except OSError:
            pass


def enveloppe(env_id, destinataire_hex, charge=b"message-opaque"):
    """Enveloppe binaire du core : id(8)||dest(32)||exp(32)||cré(8)||exp(8)||len(4)||charge."""
    identite = bytes.fromhex(destinataire_hex)
    if len(identite) != 32:
        raise ValueError("identité : 64 caractères hex attendus")
    maintenant = int(time.time())
    return (
        struct.pack(">Q", env_id)
        + identite
        + b"\x00" * 32  # sealed sender
        + struct.pack(">Q", maintenant)
        + struct.pack(">Q", maintenant + 86400)
        + struct.pack(">I", len(charge))
        + charge
    )


def fetch(ws, identite_hex):
    ws.envoyer_binaire(bytes([0x11]) + bytes.fromhex(identite_hex))
    return ws.recevoir()


def put(ws, env):
    ws.envoyer_binaire(bytes([0x10]) + struct.pack(">I", len(env)) + env)
    return ws.recevoir()


def livraisons(reponse):
    if len(reponse) < 5 or reponse[0] != 0x12:
        return []
    total = struct.unpack(">I", reponse[1:5])[0]
    envs = []
    curseur = 5
    for _ in range(total):
        n = struct.unpack(">I", reponse[curseur:curseur + 4])[0]
        envs.append(reponse[curseur + 4:curseur + 4 + n])
        curseur += 4 + n
    return envs


def attendre_livraison(port, identite_hex, tentatives=25):
    for _ in range(tentatives):
        ws = WsClient(port)
        try:
            envs = livraisons(fetch(ws, identite_hex))
            if envs:
                return envs
        finally:
            ws.fermer()
        time.sleep(0.2)
    return []


def repo_backend():
    ici = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(ici), "backend")


def main():
    racine = tempfile.mkdtemp(prefix="dring-fed-smoke-")
    processus = []
    fichiers = []

    def arreter():
        for p in processus:
            try:
                p.send_signal(signal.SIGTERM)
            except OSError:
                pass
        for p in processus:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        for f in fichiers:
            try:
                f.close()
            except OSError:
                pass

    try:
        binaire = os.environ.get("DRING_BIN")
        if not binaire or not os.path.exists(binaire):
            if os.environ.get("SKIP_BUILD") == "1":
                log("SKIP_BUILD=1 mais DRING_BIN absent")
                return 2
            log("compilation du serveur (go build)…")
            binaire = os.path.join(racine, "dring-server")
            subprocess.run(
                ["go", "build", "-o", binaire, "./cmd/server"],
                cwd=repo_backend(),
                check=True,
            )

        nats_bin = os.environ.get("NATS_BIN", "nats-server")
        log("démarrage de nats-server…")
        nats_log = open(os.path.join(racine, "nats.log"), "w")
        fichiers.append(nats_log)
        processus.append(
            subprocess.Popen(
                [nats_bin, "-p", str(PORT_NATS)],
                stdout=nats_log,
                stderr=subprocess.STDOUT,
            )
        )
        time.sleep(1.0)

        def demarrer_relais(port, fed_id):
            env = dict(os.environ)
            env.update(
                {
                    "DRING_ADDR": HOTE + ":" + str(port),
                    "DRING_RELAY_STORE": "memory",
                    "DRING_NATS_URL": "nats://" + HOTE + ":" + str(PORT_NATS),
                    "DRING_FED_ID": fed_id,
                    "DRING_LOG_LEVEL": "info",
                }
            )
            log("relais " + fed_id + " sur tcp/" + str(port) + "…")
            sortie = open(os.path.join(racine, fed_id + ".log"), "w")
            fichiers.append(sortie)
            processus.append(
                subprocess.Popen(
                    [binaire],
                    env=env,
                    stdout=sortie,
                    stderr=subprocess.STDOUT,
                )
            )
            if not healthz(port):
                log("healthz injoignable sur tcp/" + str(port))
                return False
            return True

        if not demarrer_relais(PORT_A, "relais-a"):
            return 1
        if not demarrer_relais(PORT_B, "relais-b"):
            return 1

        # Identités de test (hex 64) : arbitraires, opaques pour les relais.
        x = os.urandom(32).hex()
        z = os.urandom(32).hex()

        # 1) X relève chez B : annonce d'hébergement vers A.
        ws_b = WsClient(PORT_B)
        try:
            if livraisons(fetch(ws_b, x)):
                log("échec : X ne devrait rien avoir au premier relevé")
                return 1
        finally:
            ws_b.fermer()
        log("1) relevé de X chez B (annonce d'hébergement émise)")

        # 2) dépôt pour X chez A -> transfert ciblé vers B.
        ws_a = WsClient(PORT_A)
        try:
            if put(ws_a, enveloppe(1, x)) != b"\x01":
                log("échec : dépôt refusé chez A")
                return 1
        finally:
            ws_a.fermer()
        if not attendre_livraison(PORT_B, x):
            log("échec : l'enveloppe n'est pas arrivée chez B")
            return 1
        log("2) transfert ciblé A -> B : enveloppe livrée chez B ✓")

        # 3) identité inconnue Z : dépôt chez A, rangé localement.
        ws_a = WsClient(PORT_A)
        try:
            if put(ws_a, enveloppe(2, z)) != b"\x01":
                log("échec : dépôt refusé chez A pour Z")
                return 1
        finally:
            ws_a.fermer()
        if not attendre_livraison(PORT_A, z):
            log("échec : Z n'a pas été rangé localement chez A")
            return 1
        log("3) destinataire inconnu : enveloppe rangée localement ✓")

        log("FUMÉE FÉDÉRATION : OK (logs dans " + racine + ")")
        return 0
    finally:
        arreter()


if __name__ == "__main__":
    sys.exit(main())
