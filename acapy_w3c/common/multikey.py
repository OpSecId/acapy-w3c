"""Multikey public keys, did:key identifiers and Askar signers.

Spec: Controlled Identifiers v1.0, 2.2.2 Multikey
https://www.w3.org/TR/cid-1.0/#Multikey

The key types the cryptosuites use: Ed25519 (VC DI EdDSA 2.1.1) and P-256
and P-384, as compressed points (VC DI ECDSA 2.1.1: "a Multicodec value
other than 0x1200 or 0x1201" is an error).
"""

import base58
from aries_askar import Key, KeyAlg

ED25519 = "Ed25519"
P256 = "P-256"
P384 = "P-384"

# Key type -> (Askar algorithm, Multicodec header as a varint, public key size)
KEY_TYPES = {
    ED25519: (KeyAlg.ED25519, b"\xed\x01", 32),
    P256: (KeyAlg.P256, b"\x80\x24", 33),
    P384: (KeyAlg.P384, b"\x81\x24", 49),
}
ALGORITHMS = {alg: key_type for key_type, (alg, _, _) in KEY_TYPES.items()}


def key_type_of(key: Key) -> str:
    """The key type name of an Askar key."""
    return ALGORITHMS[key.algorithm]


def multikey_bytes(key_type: str, public_key: bytes) -> bytes:
    """A public key with its Multicodec header (the decoded Multikey value)."""
    return KEY_TYPES[key_type][1] + public_key


def public_key_multibase(key: Key) -> str:
    """The Multikey publicKeyMultibase (base58-btc) of an Askar key."""
    data = multikey_bytes(key_type_of(key), key.get_public_bytes())
    return "z" + base58.b58encode(data).decode()


def decode_multikey(data: bytes) -> tuple[str, bytes] | None:
    """The key type and raw public key of a decoded Multikey value, or None.

    Only the headers and sizes in ``KEY_TYPES`` are accepted, so an ECDSA
    key must be a compressed point.
    """
    for key_type, (_, header, size) in KEY_TYPES.items():
        if data.startswith(header) and len(data) == len(header) + size:
            return key_type, data[len(header) :]
    return None


def did_key(key: Key) -> tuple[str, str]:
    """The did:key DID of an Askar key and its verification method id."""
    value = public_key_multibase(key)
    return f"did:key:{value}", f"did:key:{value}#{value}"


class KeySigner:
    """Signs with an Askar key for a verification method.

    Askar signs Ed25519 with Pure EdDSA (RFC 8032), P-256 with ECDSA and
    SHA-256 and P-384 with ECDSA and SHA-384; ECDSA signatures are r || s
    (64 and 96 bytes).
    """

    def __init__(self, key: Key, verification_method: str):
        """Wrap an Askar key."""
        self.key = key
        self.key_type = key_type_of(key)
        self.verification_method = verification_method

    def sign(self, data: bytes) -> bytes:
        """The signature of data."""
        return self.key.sign_message(data)
