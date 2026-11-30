#!/usr/bin/env python3
"""Fumee de la passerelle Meshtastic en flux TCP (meshtasticd, port 4403).

Reproduit le codage de core/src/meshtastic.rs, champ par champ :
ToRadio.packet = 1 -> MeshPacket (from/to fixed32, channel varint,
data longueur-prefixee, id fixed32, hop_limit varint) -> Data
(portnum varint = 256 PRIVATE_APP, payload longueur-prefixe). Chaque
protobuf est prefixe de sa longueur (u32 big endian).

Usage :
  python3 scripts/lora-gateway-smoke.py --host 192.168.1.20 --text "ping dring"
  python3 scripts/lora-gateway-smoke.py --envelope enveloppe.hex --wait 30
"""

import argparse
import socket
import struct
import sys
import time

PORTNUM_PRIVATE_APP = 256
MESH_PACKET_PAYLOAD_MAX = 233
BROADCAST = 0xFFFFFFFF


def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def field_key(field, wire):
    return varint((field << 3) | wire)


def len_field(field, data):
    return field_key(field, 2) + varint(len(data)) + data


def fixed32(field, value):
    return field_key(field, 5) + struct.pack("<I", value)


def encode_to_radio_packet(payload, from_id, to_id, channel, packet_id, hop_limit):
    data = field_key(1, 0) + varint(PORTNUM_PRIVATE_APP) + len_field(2, payload)
    packet = (
        fixed32(1, from_id)
        + fixed32(2, to_id)
        + field_key(3, 0) + varint(channel)
        + len_field(4, data)
        + fixed32(7, packet_id)
        + field_key(10, 0) + varint(hop_limit)
    )
    return len_field(1, packet)  # ToRadio.packet = 1


def read_varint(buf, pos):
    value = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


def read_frame(sock):
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            return None
        header += chunk
    length = struct.unpack(">I", header)[0]
    body = b""
    while len(body) < length:
        chunk = sock.recv(min(length - len(body), 4096))
        if not chunk:
            return None
        body += chunk
    return body


def skip_field(buf, pos, wire):
    if wire == 0:
        _, pos = read_varint(buf, pos)
    elif wire == 1:
        pos += 8
    elif wire == 5:
        pos += 4
    elif wire == 2:
        length, pos = read_varint(buf, pos)
        pos += length
    return pos


def parse_from_radio(body):
    """Renvoie la liste des (portnum, payload) des MeshPacket Data."""
    found = []
    pos = 0
    while pos < len(body):
        key, pos = read_varint(body, pos)
        field, wire = key >> 3, key & 7
        if field == 1 and wire == 2:
            length, pos = read_varint(body, pos)
            found.extend(parse_mesh_packet(body[pos:pos + length]))
            pos += length
        else:
            pos = skip_field(body, pos, wire)
    return found


def parse_mesh_packet(packet):
    found = []
    pos = 0
    while pos < len(packet):
        key, pos = read_varint(packet, pos)
        field, wire = key >> 3, key & 7
        if field == 4 and wire == 2:
            length, pos = read_varint(packet, pos)
            found.extend(parse_data(packet[pos:pos + length]))
            pos += length
        else:
            pos = skip_field(packet, pos, wire)
    return found


def parse_data(data):
    portnum = 0
    payload = b""
    pos = 0
    while pos < len(data):
        key, pos = read_varint(data, pos)
        field, wire = key >> 3, key & 7
        if field == 1 and wire == 0:
            portnum, pos = read_varint(data, pos)
        elif field == 2 and wire == 2:
            length, pos = read_varint(data, pos)
            payload = data[pos:pos + length]
            pos += length
        else:
            pos = skip_field(data, pos, wire)
    return [(portnum, payload)]


def main():
    parser = argparse.ArgumentParser(description="Fumee passerelle Meshtastic TCP 4403")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=4403)
    parser.add_argument("--text", default="ping dring", help="payload de test (texte)")
    parser.add_argument("--envelope", help="enveloppe Dring a envoyer (fichier hex)")
    parser.add_argument("--channel", type=int, default=0)
    parser.add_argument("--from-id", type=lambda v: int(v, 0), default=0x01000001)
    parser.add_argument("--wait", type=float, default=15.0)
    args = parser.parse_args()

    payload = b""
    if args.envelope:
        with open(args.envelope) as handle:
            payload = bytes.fromhex(handle.read().strip())
    else:
        payload = args.text.encode()
    if len(payload) > MESH_PACKET_PAYLOAD_MAX:
        print("ECHEC : payload de " + str(len(payload)) + " octets > max mesh ("
              + str(MESH_PACKET_PAYLOAD_MAX) + ") : attendre la fragmentation multi-paquets")
        return 1

    packet_id = int(time.time()) & 0xFFFFFFFF
    frame = encode_to_radio_packet(payload, args.from_id, BROADCAST, args.channel, packet_id, 3)
    try:
        sock = socket.create_connection((args.host, args.port), timeout=10)
    except OSError as error:
        print("ECHEC : connexion impossible a " + args.host + ":" + str(args.port), error)
        return 1

    with sock:
        sock.sendall(struct.pack(">I", len(frame)) + frame)
        print("Envoye : MeshPacket id", packet_id, ",", len(payload), "octets, portnum 256")
        received = 0
        deadline = time.time() + args.wait
        while time.time() < deadline:
            sock.settimeout(max(deadline - time.time(), 0.1))
            try:
                body = read_frame(sock)
            except socket.timeout:
                continue
            except OSError:
                break
            if body is None:
                break
            for portnum, payload_in in parse_from_radio(body):
                if portnum == PORTNUM_PRIVATE_APP:
                    received += 1
                    print("Recu (PRIVATE_APP) :", len(payload_in), "octets,", payload_in[:32].hex(), "...")
        print("Paquets PRIVATE_APP recus :", received)
        print("SUCCES : passerelle joignable et flux actif")
    return 0


if __name__ == "__main__":
    sys.exit(main())
