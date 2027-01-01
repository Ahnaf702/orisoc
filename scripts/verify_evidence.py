#!/usr/bin/env python3
"""Checks a signed evidence package without OriSOC and without any other program.

    python3 verify_evidence.py PACKAGE.zip --key PUBLIC_KEY

PUBLIC_KEY is the key in base64, or the address of a file that holds it. Get it from somebody you
trust and not from the package: OriSOC shows it under "Evidence", and the package only names it.
Ends with 0 when every file is as it was signed, with 1 when something differs, and with 2 when
the package cannot be read.

The check of the signature follows RFC 8032 (Ed25519) and uses only the standard library.
"""

import argparse
import base64
import hashlib
import json
import sys
import zipfile
from pathlib import Path

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
MAX_BYTES = 8 * 1024**3


def _recover_x(y: int, sign: int) -> int:
    if y >= P:
        raise ValueError("not a point")
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        if sign:
            raise ValueError("not a point")
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        raise ValueError("not a point")
    return P - x if x & 1 != sign else x


_BY = 4 * pow(5, P - 2, P) % P
BASE = (_recover_x(_BY, 0), _BY, 1, _recover_x(_BY, 0) * _BY % P)
Point = tuple[int, int, int, int]


def _add(a: Point, b: Point) -> Point:
    e1 = (a[1] - a[0]) * (b[1] - b[0]) % P
    e2 = (a[1] + a[0]) * (b[1] + b[0]) % P
    e3, e4 = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    e, f, g, h = e2 - e1, e4 - e3, e4 + e3, e2 + e1
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _times(n: int, a: Point) -> Point:
    found: Point = (0, 1, 1, 0)
    while n:
        if n & 1:
            found = _add(found, a)
        a, n = _add(a, a), n >> 1
    return found


def _point(data: bytes) -> Point:
    number = int.from_bytes(data, "little")
    y = number & ((1 << 255) - 1)
    x = _recover_x(y, number >> 255)
    return (x, y, 1, x * y % P)


def is_signed(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        a, r = _point(public), _point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    left, right = _times(s, BASE), _add(r, _times(h, a))
    return (left[0] * right[2] - right[0] * left[2]) % P == 0 and (
        left[1] * right[2] - right[1] * left[2]) % P == 0  # fmt: skip


def read_key(given: str) -> bytes:
    """A key in base64, or a file that holds it."""
    value = Path(given).read_text() if len(given) < 4000 and Path(given).is_file() else given
    return base64.b64decode(value.strip(), validate=True)


def check(path: Path, public: bytes) -> list[str]:
    """What is wrong. An empty list means that the package is as it was signed."""
    with zipfile.ZipFile(path) as package:
        names = package.namelist()
        if len(names) != len(set(names)):
            return ["Two files have the same name."]
        if "MANIFEST.json" not in names or "MANIFEST.sig" not in names:
            return ["The package is not signed."]
        text = package.read("MANIFEST.json")
        try:
            signature = base64.b64decode(package.read("MANIFEST.sig").strip(), validate=True)
        except ValueError:
            return ["The signature cannot be read."]
        if not is_signed(public, text, signature):
            return ["The signature does not belong to this list of files and this key."]
        manifest = json.loads(text)
        wanted = {f["name"]: f for f in manifest["files"]}
        wrong = [f"{n} is not in the signed list." for n in names
                 if n not in wanted and n not in ("MANIFEST.json", "MANIFEST.sig")]  # fmt: skip
        for name, facts in wanted.items():
            if name not in names:
                wrong.append(f"{name} is missing.")
                continue
            if package.getinfo(name).file_size > MAX_BYTES:
                wrong.append(f"{name} is larger than this program reads.")
                continue
            digest = hashlib.sha256()
            with package.open(name) as file:
                while part := file.read(1024 * 1024):
                    digest.update(part)
            if digest.hexdigest() != facts["sha256"]:
                wrong.append(f"{name} was changed.")
        return wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("package", type=Path)
    parser.add_argument("--key", required=True, help="the public key in base64, or a file with it")
    options = parser.parse_args()
    try:
        public = read_key(options.key)
        wrong = check(options.package, public)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"This cannot be checked: {exc}", file=sys.stderr)
        return 2
    for line in wrong:
        print(f"WRONG  {line}")
    if not wrong:
        with zipfile.ZipFile(options.package) as package:
            manifest = json.loads(package.read("MANIFEST.json"))
        print(f"OK     {len(manifest['files'])} files are as they were signed on {manifest['signed_at']} "
              f"by tenant {manifest['tenant']} with key {manifest['key_id']}.")  # fmt: skip
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
