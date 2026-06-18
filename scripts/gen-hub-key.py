#!/usr/bin/env python3
"""Generate the hub's Ed25519 signing keypair.

Writes the private key (hex, one line) to keys/hub-ed25519 and the public key
to keys/hub-ed25519.pub. The hub loads the private key to sign approved
directives; each executor is configured with the public key (HUB_PUBKEY) to
verify them.

Usage:
    python3 scripts/gen-hub-key.py [output_dir]   # default: ./keys
"""
import os
import stat
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "keys"
    os.makedirs(out_dir, exist_ok=True)
    priv_path = os.path.join(out_dir, "hub-ed25519")
    pub_path = priv_path + ".pub"

    if os.path.exists(priv_path):
        sys.exit(f"refusing to overwrite existing key: {priv_path}")

    key = Ed25519PrivateKey.generate()
    priv_hex = key.private_bytes_raw().hex()
    pub_hex = key.public_key().public_bytes_raw().hex()

    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(priv_hex + "\n")
    os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)

    with open(pub_path, "w") as f:
        f.write(pub_hex + "\n")

    print(f"private key: {priv_path} (mode 600 — keep on the hub only)")
    print(f"public key:  {pub_path}")
    print(f"\nHUB_PUBKEY for each executor:\n{pub_hex}")


if __name__ == "__main__":
    main()
