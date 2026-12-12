# SPDX-License-Identifier: MIT
"""Regenerate the synthetic fixtures in test_peer_authentication.cpp.

Uses only Python's standard library and independently constructs wire bytes.
The synthetic key shares and signatures are not valid P-256 test vectors.
"""

import hashlib
import hmac
import struct

LABEL = b"RWSRT-PEERAUTH-1"


def hmac256(key: bytes, message: bytes) -> bytes:
    return hmac.digest(key, message, "sha256")


def message(kind: int, flags: int = 0) -> bytes:
    size = {1: 136, 2: 232, 3: 104}[kind]
    content = bytearray(size)
    content[:8] = bytes([1, kind, 1, flags, 2, 16, 0, 0])
    if kind != 3:
        content[8:40] = b"\x01" * 32
        content[40:104] = b"\x02" * 64
        content[104:136] = b"\x03" * 32
    if kind != 1:
        offset = 136 if kind == 2 else 8
        content[offset : offset + 64] = b"\x04" * 64
        content[offset + 64 : offset + 96] = b"\x05" * 32
    header = struct.pack(
        "!12I", 5, 4, 0, 1500, 25600,
        0xFFFFFFFE if kind == 3 else 0xFFFFFFFF, 0, 0, 0, 0, 0, 0,
    )
    if flags & 0x04 and kind != 3:
        # Backup membership belongs to CONCLUSION only, never AGREEMENT.
        group_id = 0x40000011 if kind == 1 else 0x40000022
        header += struct.pack("!HHIBBH", 8, 2, group_id, 2, 0, 0)
    return header + struct.pack("!HH", 0x7F16, size // 4) + content


def frame(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data


def expand(root: bytes, number: int, transcript_hash: bytes) -> bytes:
    return hmac256(root, LABEL + bytes([number]) + transcript_hash + b"\x01")


def compute(flags: int) -> list[tuple[str, bytes]]:
    m1, m2, m3 = (message(kind, flags) for kind in (1, 2, 3))
    m2_zero = m2[:-96] + bytes(96)
    m3_zero = m3[:-96] + bytes(96)
    th_l = hashlib.sha256(LABEL + frame(m1) + frame(m2_zero)).digest()
    th_c = hashlib.sha256(LABEL + frame(m1) + frame(m2) + frame(m3_zero)).digest()
    hs = hmac256(bytes(32), bytes(range(32)))
    hkey1, hkey2 = (expand(hs, number, th_l) for number in (1, 2))
    if flags & 0x02:
        ikm = bytes(32)
    else:
        ikm = hashlib.pbkdf2_hmac(
            "sha1", b"fixture passphrase", LABEL + b"\x01" * 32 + b"\x02" * 32,
            2048, 32,
        )
    master = hmac256(hkey2, ikm)
    vectors = [
        ("th_L", th_l),
        ("th_C", th_c),
        ("hkey2", hkey2),
        ("confirm_L", hmac256(hkey1, th_l + b"\x04" * 64)),
        ("confirm_C", hmac256(expand(master, 3, th_c), th_c + b"\x04" * 64)),
    ]
    vectors.extend((f"key{number}", expand(master, number, th_c)) for number in (4, 5, 6))
    if flags & 0x01:
        vectors.extend((f"key{number}", expand(master, number, th_c)) for number in (7, 8))
    return vectors


def main() -> None:
    for flags, label in (
        (0x00, "flags_0x00"),
        (0x01, "flags_0x01"),
        (0x03, "flags_0x03"),
        (0x05, "flags_0x05"),
        (0x07, "flags_0x07"),
    ):
        print(f"# {label}")
        for name, value in compute(flags):
            print(name, value.hex())


if __name__ == "__main__":
    main()
