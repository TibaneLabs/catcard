#!/usr/bin/env python3
"""Rebuild the BIP-39 tables with python3 tools/nfkd.py path/to/UnicodeData.txt.

Source: https://www.unicode.org/Public/17.0.0/ucd/UnicodeData.txt
Unicode License v3 in THIRD-PARTY-NOTICES.md. No downloads at build time.
See crates/catcard-wallet/src/bip39/nfkd.rs for the decoder and conformance test.
"""

from functools import cache
from hashlib import sha256
from pathlib import Path
import sys

DEST = Path(__file__).resolve().parents[1] / "crates/catcard-wallet/src/bip39"
SHA256 = "2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c"


def uleb(n):
    assert n >= 0
    while n >= 128:
        yield 128 | (n & 127)
        n >>= 7
    yield n


def runs(table):
    """Combine consecutive singleton mappings to equal or consecutive scalars."""
    next_cp = 0
    for cp, values in table.items():
        if cp < next_cp:
            continue
        next_cp = cp + 1
        tag = min(3, len(values) - 1)
        if len(values) == 1:
            for step in (0, 1):
                while table.get(next_cp) == (values[0] + (next_cp - cp) * step,):
                    next_cp += 1
                if next_cp > cp + 1:
                    tag = 4 + step
                    break
        yield cp, next_cp, tag, values


def encode(table):
    """Delta-code each output column separately, restarting every 128 records."""
    encoded = bytearray()
    records = list(runs(table))
    for start in range(0, len(records), 128):
        rows = records[start:start + 128]
        previous = [0] * 18
        block = bytearray()
        next_cp = 0
        for cp, end, tag, values in rows:
            block.extend(uleb(8 * (cp - next_cp) + tag))
            if tag == 3:
                block.extend(uleb(len(values) - 4))
            if tag >= 4:
                block.extend(uleb(end - cp - 2))
            next_cp = end
            for i, value in enumerate(values):
                delta = value - previous[i]
                block.extend(uleb(2 * delta if delta >= 0 else -2 * delta - 1))
                previous[i] = value
        # Exclusive limit and byte length allow skipping entire blocks.
        encoded.extend(uleb(next_cp))
        encoded.extend(uleb(len(block)))
        encoded.extend(block)
    return encoded


def generate(data):
    if sha256(data).hexdigest() != SHA256:
        raise SystemExit("Expected unmodified UnicodeData.txt from Unicode 17.0.0")
    mappings = {}
    classes = {}
    for row in data.decode().splitlines():
        fields = row.split(";")
        cp = int(fields[0], 16)
        if int(fields[3]):
            classes[cp] = (int(fields[3]),)
        if fields[5]:
            # Both canonical and compatibility decompositions. Ignore the type tag.
            mappings[cp] = [int(x, 16) for x in fields[5].split() if not x.startswith("<")]

    @cache
    def expand(cp):
        if cp not in mappings:
            return (cp,)
        return tuple(scalar for child in mappings[cp] for scalar in expand(child))

    expanded = {cp: expand(cp) for cp in mappings}
    for cp, values in expanded.items():
        # Hangul is algorithmic. No mapping may need a second Hangul pass.
        assert not any(0xAC00 <= v < 0xD7A4 for v in values)
        # One scratch slot per input byte suffices even after decomposition.
        assert sum(v in classes for v in values) <= len(chr(cp).encode())
    for name, table in (("nfkd.dat", expanded), ("ccc.dat", classes)):
        encoded = encode(table)
        (DEST / name).write_bytes(encoded)
        print(f"{name}: {len(table)} mappings in {len(encoded)} bytes")


if __name__ == "__main__":
    generate(Path(sys.argv[1]).read_bytes())
