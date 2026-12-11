"""Sign a dashboard challenge with a did:key.

Make a key (its file is readable by you only; the DID is printed, the key
never is)::

    python -m acapy_w3c.dashboard.sign new KEYFILE

Sign a challenge read from standard input; the multibase (base58btc)
signature is printed::

    python -m acapy_w3c.dashboard.sign KEYFILE < challenge.txt

The DID of a key file::

    python -m acapy_w3c.dashboard.sign did KEYFILE
"""

import os
import sys
from pathlib import Path

import base58
from aries_askar import Key, KeyAlg

ED25519_PUB = b"\xed\x01"


def did_of(key: Key) -> str:
    """The did:key of an Ed25519 key."""
    public = base58.b58encode(ED25519_PUB + key.get_public_bytes()).decode()
    return f"did:key:z{public}"


def new_key(path: Path) -> str:
    """Write a new Ed25519 secret to ``path`` (mode 0600); return its DID."""
    key = Key.generate(KeyAlg.ED25519)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(key.get_secret_bytes())
    return did_of(key)


def load_key(path: Path) -> Key:
    """The Ed25519 key in a file written by ``new_key``."""
    secret = path.read_bytes()
    if len(secret) != 32:
        raise ValueError(f"{path} is not a key file made by 'new'")
    return Key.from_secret_bytes(KeyAlg.ED25519, secret)


def normalize(challenge: str) -> str:
    """The challenge as the dashboard issued it: LF line ends, a final LF."""
    text = challenge.replace("\r\n", "\n")
    return text if text.endswith("\n") else text + "\n"


def sign(key: Key, challenge: str) -> str:
    """The multibase base58btc Ed25519 signature of the challenge."""
    signature = key.sign_message(normalize(challenge).encode())
    return "z" + base58.b58encode(signature).decode()


def main(argv: list[str]) -> int:
    """Run the command line."""
    if len(argv) == 2 and argv[0] == "new":
        print(new_key(Path(argv[1])))
        return 0
    if len(argv) == 2 and argv[0] == "did":
        print(did_of(load_key(Path(argv[1]))))
        return 0
    if len(argv) == 1:
        key = load_key(Path(argv[0]))
        challenge = sys.stdin.read()
        if not challenge.strip():
            print("no challenge on standard input", file=sys.stderr)
            return 2
        print(sign(key, challenge))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
