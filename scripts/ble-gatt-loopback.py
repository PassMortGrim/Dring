#!/usr/bin/env python3
"""Boucle de test BLE (GATT) de Dring, cote hote central (Linux).

Teste un peripherique Dring (application Android en developpement, ou
un peripherique GATT de simulation type nRF Connect) :

1. scan + connexion au peripherique nomme "Dring" (--name, --address) ;
2. lecture du MTU annonce (caracteristique DRING_MTU, u16 little-endian),
   meme regle de negociation que core/src/ble.rs (borne [20, 517],
   repli conservateur 185) ;
3. decoupe et ecriture d'un payload de test vers DRING_WRITE avec
   l'en-tete du moteur : id u32 BE + total u16 BE + index u16 BE
   (tranches de mtu - 3 - 8 octets) ;
4. reassemblage des notifications DRING_NOTIFY et affichage.

Usage :
  pip install bleak
  python3 scripts/ble-gatt-loopback.py --address XX:XX:XX:XX:XX:XX --payload "ping"
  python3 scripts/ble-gatt-loopback.py --payload-file enveloppe.hex
"""

import argparse
import asyncio
import struct
import sys

from bleak import BleakClient, BleakScanner

DRING_SERVICE = "8e6b0001-2a3d-4c5e-8f60-1a2b-3c4d-5e6f"
DRING_WRITE = "8e6b0002-2a3d-4c5e-8f60-1a2b-3c4d-5e6f"
DRING_NOTIFY = "8e6b0003-2a3d-4c5e-8f60-1a2b-3c4d-5e6f"
DRING_MTU = "8e6b0004-2a3d-4c5e-8f60-1a2b-3c4d-5e6f"

BLE_HEADER_LEN = 8
BLE_MTU_DEFAULT = 20
BLE_MTU_MAX = 517
BLE_MTU_CONSERVATIVE = 185


def negotiated_mtu(advertised, fallback):
    """Meme regle que core/src/ble.rs (negotiated_mtu)."""
    if advertised is not None and advertised >= BLE_MTU_DEFAULT:
        return min(advertised, BLE_MTU_MAX)
    return fallback


def fragment(payload, message_id, mtu):
    """Meme cadrage que core/src/ble.rs (fragment)."""
    chunk_payload = max(mtu - 3 - BLE_HEADER_LEN, 0)
    if chunk_payload == 0:
        raise ValueError("MTU trop petit (min 12)")
    total = max(-(-len(payload) // chunk_payload), 1)
    chunks = []
    for index in range(total):
        start = index * chunk_payload
        end = min((index + 1) * chunk_payload, len(payload))
        header = struct.pack(">IHH", message_id, total, index)
        chunks.append(header + payload[start:end])
    return chunks


class Reassembler:
    """Meme reassemblage que core/src/ble.rs (Reassembler)."""

    def __init__(self):
        self.parts = {}

    def feed(self, chunk):
        if len(chunk) < BLE_HEADER_LEN:
            return None
        message_id, total, index = struct.unpack(">IHH", chunk[:BLE_HEADER_LEN])
        messages = self.parts.setdefault(message_id, {})
        messages[index] = chunk[BLE_HEADER_LEN:]
        if len(messages) == total:
            data = b"".join(messages[i] for i in range(total))
            del self.parts[message_id]
            return data
        return None


async def main():
    parser = argparse.ArgumentParser(description="Test BLE GATT Dring (central)")
    parser.add_argument("--name", default="Dring")
    parser.add_argument("--address")
    parser.add_argument("--payload", help="payload texte a envoyer")
    parser.add_argument("--payload-file", help="payload a envoyer (fichier hex)")
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args()

    if args.address:
        device = await BleakScanner.find_device_by_address(args.address, timeout=args.timeout)
    else:
        device = await BleakScanner.find_device_by_name(args.name, timeout=args.timeout)
    if device is None:
        print("ECHEC : peripherique Dring introuvable (nom " + args.name + ")")
        return 1
    print("Peripherique trouve :", device.name, device.address)

    notifications = []
    async with BleakClient(device) as client:
        advertised = None
        try:
            raw = await client.read_gatt_char(DRING_MTU)
            advertised = struct.unpack("<H", raw)[0]
        except Exception:
            print("DRING_MTU illisible : repli conservateur")
        mtu = negotiated_mtu(advertised, BLE_MTU_CONSERVATIVE)
        print("MTU annonce :", advertised, "-> MTU utilise :", mtu)

        await client.start_notify(DRING_NOTIFY, lambda _h, data: notifications.append(data))

        payload = b""
        if args.payload_file:
            with open(args.payload_file) as handle:
                payload = bytes.fromhex(handle.read().strip())
        elif args.payload:
            payload = args.payload.encode()
        if payload:
            chunks = fragment(payload, 1, mtu)
            for chunk in chunks:
                await client.write_gatt_char(DRING_WRITE, chunk, response=False)
            print("Ecrit :", len(chunks), "tranches,", len(payload), "octets")
        else:
            print("Pas de payload : ecoute seule")
        await asyncio.sleep(5.0)
        await client.stop_notify(DRING_NOTIFY)

    reassembler = Reassembler()
    assembled = None
    for chunk in notifications:
        assembled = reassembler.feed(chunk) or assembled
    print("Notifications recues :", len(notifications))
    if assembled is not None:
        print("Reassemble :", len(assembled), "octets,", assembled[:32].hex(), "...")
    else:
        print("Rien a reassembler (le peripherique n'acquitte pas forcement)")
    print("SUCCES : boucle BLE terminee, comparer avec la sortie du peripherique")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
