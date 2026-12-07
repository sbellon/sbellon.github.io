#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42"]
# ///
"""Encrypt the contact email address into index.html.

The address is asked for interactively and never written to disk in clear text.
It is encrypted with AES-256-GCM under a key derived by PBKDF2-HMAC-SHA256 from a
random salt. The salt, IV, iteration count and ciphertext are written into the
``data-*`` attributes of the ``#mail`` link in index.html. The page derives the
same key with WebCrypto when the link is clicked: the iteration count makes that
deliberately cost a few hundred milliseconds of CPU, for every visitor and bot.

Usage:  uv run tools/encrypt-email.py [--iterations N]
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import sys
import time
from getpass import getpass
from hashlib import pbkdf2_hmac
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

INDEX = Path(__file__).resolve().parent.parent / "index.html"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ATTRS = ("data-salt", "data-iv", "data-iter", "data-ct")
# Public on purpose: the protection is the cost of the key derivation, not a secret.
# Must match PASSPHRASE in the script in index.html.
PASSPHRASE = b"sbellon.github.io"


def ask_address() -> str:
    """Prompt for the address (twice on a terminal, once when piped)."""
    if not sys.stdin.isatty():
        return sys.stdin.readline().strip()
    first = getpass("Email address: ").strip()
    if getpass("Repeat address: ").strip() != first:
        sys.exit("Addresses do not match.")
    return first


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--iterations",
        type=int,
        default=1_000_000,
        help="PBKDF2 iterations; about 250 ms in desktop Chrome at the default",
    )
    args = parser.parse_args()

    address = ask_address()
    if not EMAIL_RE.match(address):
        sys.exit("That does not look like an email address.")

    salt, iv = os.urandom(16), os.urandom(12)
    start = time.perf_counter()
    key = pbkdf2_hmac("sha256", PASSPHRASE, salt, args.iterations, 32)
    elapsed = time.perf_counter() - start
    ciphertext = AESGCM(key).encrypt(iv, address.encode(), None)

    values = {
        "data-salt": base64.b64encode(salt).decode(),
        "data-iv": base64.b64encode(iv).decode(),
        "data-iter": str(args.iterations),
        "data-ct": base64.b64encode(ciphertext).decode(),
    }
    html = INDEX.read_text(encoding="utf-8")
    for attr in ATTRS:
        html, count = re.subn(
            rf'(<a id="mail"[^>]*?\s{attr}=")[^"]*(")',
            lambda m, v=values[attr]: m.group(1) + v + m.group(2),
            html,
        )
        if count != 1:
            sys.exit(f'index.html: expected one {attr} on <a id="mail">, found {count}.')
    INDEX.write_text(html, encoding="utf-8")

    print(
        f"Updated {INDEX.name}: {args.iterations:,} iterations "
        f"(key derivation took {elapsed * 1000:.0f} ms here)."
    )


if __name__ == "__main__":
    main()
