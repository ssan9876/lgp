"""Writes the binary seeds of the sid, secdesc and inifile fuzz targets: python3 gen.py (from fuzz/seeds)."""

import struct
import uuid


def sid(revision, authority, subs):
    return bytes([revision, len(subs)]) + authority.to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


EVERYONE = sid(1, 1, [0])
AUTH_USERS = sid(1, 5, [11])
DOMAIN_USER = sid(1, 5, [21, 1, 2, 3, 1104])
APPLY_GP = uuid.UUID("edacfd8f-ffb3-11d1-b41d-00a0c968f939").bytes_le
OTHER = uuid.UUID("bf9679c0-0de6-11d0-a285-00aa003049e2").bytes_le


def ace(ace_type, flags, body):
    return bytes([ace_type, flags]) + struct.pack("<H", len(body) + 4) + body


def object_ace(allow, s, guid, inherited=None, flags=0):
    oflags = (1 if guid else 0) | (2 if inherited else 0)
    body = struct.pack("<II", 0x100, oflags) + (guid or b"") + (inherited or b"") + s
    return ace(0x05 if allow else 0x06, flags, body)


def plain_ace(allow, s, mask=0x100, flags=0):
    return ace(0x00 if allow else 0x01, flags, struct.pack("<I", mask) + s)


def sd(aces, control=0x8004):
    body = b"".join(aces)
    dacl = struct.pack("<BBHHH", 4, 0, 8 + len(body), len(aces), 0) + body
    return struct.pack("<BBHIIII", 1, 0, control, 0, 0, 0, 20) + dacl


SEEDS = {
    "inifile/many-scripts": struct.pack("<H", 0xFFFF),
    "sid/domain-admins": sid(1, 5, [21, 1004336348, 1177238915, 682003330, 512]),
    "sid/everyone": EVERYONE,
    "sid/large-authority": sid(1, 0x1234_5678_9ABC, [7]),
    "secdesc/allow-object": sd([object_ace(False, DOMAIN_USER, APPLY_GP), object_ace(True, AUTH_USERS, APPLY_GP)]),
    "secdesc/mixed": sd(
        [
            plain_ace(True, EVERYONE, 0x10000000, flags=0x08),
            object_ace(True, EVERYONE, OTHER, inherited=APPLY_GP),
            plain_ace(False, DOMAIN_USER),
            object_ace(True, EVERYONE, None),
        ]
    ),
    "secdesc/null-dacl": sd([], control=0x8000),
}

for name, data in SEEDS.items():
    with open(name, "wb") as f:
        f.write(data)
