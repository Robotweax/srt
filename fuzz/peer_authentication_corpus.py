# SPDX-License-Identifier: MIT
"""Write deterministic, synthetic parser seeds; no operational credentials."""
import argparse
import struct
from pathlib import Path


def record(kind, flags=0):
    size = {1: 136, 2: 232, 3: 104}[kind]
    data = bytearray(size)
    data[:8] = bytes([1, kind, 1, flags, 2, 16, 0, 0])
    if kind != 3:
        data[8:40] = bytes(range(32))
        data[40:104] = bytes(range(64))
        data[104:136] = bytes(range(32, 64))
    if kind != 1:
        offset = 136 if kind == 2 else 8
        data[offset:offset + 64] = bytes(range(64))
        data[offset + 64:offset + 96] = bytes(range(64, 96))
    return bytes(data)


def binding(kind, create):
    """Group record and private 0x7f17 binding, as the AG1 profiles frame them."""
    group = struct.pack("!HHII", 8, 2, 0x40000022 if kind == 2 else 0x40000011,
                        2 << 24)
    content = bytearray(80)
    content[0:4] = bytes([0, 1, kind, 1 if create else 2])
    content[4] = 2
    if create:
        content[8:24] = bytes([0x40 + kind]) * 16
    content[24:40] = bytes(range(1, 17))
    content[41] = 32
    content[48:80] = bytes(range(0x90, 0xB0))
    return group + struct.pack("!HH", 0x7F17, 20) + bytes(content)


def payload(kind, extensions=b"", flags=0):
    content = record(kind, flags=flags)
    header = struct.pack("!12I", 5, (2 << 16) | 4, 1000, 1500, 25600,
                         0xFFFFFFFE if kind == 3 else 0xFFFFFFFF,
                         456 if kind == 2 else 123, 0x12345678, 0, 0, 0, 0)
    return (header + extensions
            + struct.pack("!HH", 0x7F16, len(content) // 4) + content)


def group_extension(kind):
    """Standard SRT Group extension (0x0008) for public GROUP_BOUND profiles."""
    if kind == 3:  # Public AGREEMENT carries only PEERAUTH.
        return b""
    return struct.pack("!HHII", 8, 2, 0x40000022 if kind == 2 else 0x40000011,
                       2 << 24)


def exchange_seeds():
    """Inputs for the two-sided exchange step: selector byte, then the body.

    The selector's low three bits pick the profile (ordinary, AG1 join, AG1
    create, hybrid ACP1, passwordless, group hybrid, group passwordless) and
    the next bits the step. Steps 0 and 2 take the body as a whole M2 or M3;
    steps 1, 3 and 4 lay (offset, offset, value) triples over a genuine M2, M3
    or M1, so an empty body is the unchanged exchange.
    """
    profiles = (
        (0, "ordinary", 0x00),
        (1, "join", 0x00),
        (2, "create", 0x00),
        (3, "hybrid-acp1", 0x01),
        (4, "passwordless", 0x03),
        (5, "group-hybrid", 0x05),
        (6, "group-passwordless", 0x07),
    )
    for profile, name, flags in profiles:
        def extensions(kind, p=profile):
            if p in (1, 2):
                return binding(kind, p == 2)
            if p in (5, 6):
                return group_extension(kind)
            return b""
        for step, kind in ((0, 2), (2, 3)):
            yield (f"exchange-{name}-m{kind}",
                   bytes([profile | (step << 3)])
                   + payload(kind, extensions(kind), flags=flags))
        for step, flight in ((1, 2), (3, 3), (4, 1)):
            selector = bytes([profile | (step << 3)])
            yield f"exchange-{name}-genuine-m{flight}", selector
            # Last byte of the flight: inside the PEERAUTH record.
            yield (f"exchange-{name}-changed-m{flight}",
                   selector + bytes([0xFF, 0xFF, 0x01]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    header = struct.pack("!4I", 0x80000000, 0, 77, 456)
    written = 0
    for flags in (0x00, 0x01, 0x03, 0x05, 0x07):
        suffix = "" if flags == 0x00 else f"-f{flags:02x}"
        for kind in (1, 2, 3):
            group = group_extension(kind) if flags & 0x04 else b""
            body = payload(kind, group, flags)
            if flags & 0x04:
                invalid = b"" if group else group_extension(1)
                (args.output / f"datagram-wrong-membership-{kind}{suffix}").write_bytes(
                    header + payload(kind, invalid, flags))
                written += 1
            (args.output / f"record-{kind}{suffix}").write_bytes(record(kind, flags=flags))
            (args.output / f"datagram-{kind}{suffix}").write_bytes(header + body)
            (args.output / f"opaque-{kind}{suffix}").write_bytes(
                header + body + struct.pack("!HHI", 0x7F99, 1, 0x12345678))
            written += 3
    for bad_flags in (0x02, 0x04, 0x06, 0x08, 0xFF):
        (args.output / f"record-disallowed-f{bad_flags:02x}").write_bytes(
            record(1, flags=bad_flags))
        written += 1
    m1, m2, m3 = (payload(kind, flags=0x01) for kind in (1, 2, 3))
    (args.output / "transcripts").write_bytes(struct.pack("!HH", len(m1), len(m2)) + m1 + m2 + m3)
    written += 1
    # Public standard P-256 generator followed by a deliberately invalid signature.
    generator = bytes.fromhex(
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    (args.output / "point-and-signature").write_bytes(generator + bytes(64) + b"synthetic")
    written += 1
    for kind in (1, 2, 3):
        for create in (False, True):
            name = f"binding-{'create' if create else 'join'}-{kind}"
            (args.output / name).write_bytes(
                header + payload(kind, binding(kind, create)))
            written += 1
    for name, data in exchange_seeds():
        (args.output / name).write_bytes(data)
        written += 1
    print(f"wrote {written} deterministic peer-authentication seeds")


if __name__ == "__main__":
    main()
