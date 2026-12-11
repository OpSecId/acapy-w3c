"""Parts shared by the eddsa-rdfc-2022 and eddsa-jcs-2022 cryptosuites.

Spec: Data Integrity EdDSA Cryptosuites v1.0
https://www.w3.org/TR/vc-di-eddsa/
"""

import hashlib

import base58
from aries_askar import AskarError, Key, KeyAlg

from ....common.problems import PROOF_VERIFICATION_ERROR, ProblemError
from ....common.verification_method import retrieve_public_key
from ...vc_data_integrity.v1_0.models import Signer

# 2.1.1 Multikey: the Ed25519 public key multicodec header (0xed, varint)
ED25519_PUB_HEADER = b"\xed\x01"


class Ed25519Signer:
    """Signs with an Askar Ed25519 key for a verification method."""

    def __init__(self, key: Key, verification_method: str):
        """Wrap an Askar key."""
        self.key = key
        self.verification_method = verification_method

    def sign(self, data: bytes) -> bytes:
        """Ed25519 (Pure EdDSA, RFC 8032) signature of data."""
        return self.key.sign_message(data)


def public_key_multibase(key: Key) -> str:
    """The Multikey publicKeyMultibase of an Ed25519 key (2.1.1 Multikey)."""
    return "z" + base58.b58encode(ED25519_PUB_HEADER + key.get_public_bytes()).decode()


def did_key(key: Key) -> tuple[str, str]:
    """The did:key DID of an Ed25519 key and its verification method id."""
    value = public_key_multibase(key)
    return f"did:key:{value}", f"did:key:{value}#{value}"


def sha256(text: str) -> bytes:
    """SHA-256 of a string's UTF-8 encoding ("it MUST use UTF-8 encoding")."""
    return hashlib.sha256(text.encode("utf-8")).digest()


def multibase_base58btc(data: bytes) -> str:
    """A base58-btc Multibase value (header z)."""
    return "z" + base58.b58encode(data).decode()


def decode_proof_value(proof_value) -> bytes:
    """Multibase-decode a base58-btc proofValue.

    2.2.1 DataIntegrityProof: "The proofValue property of the proof MUST be a
    detached EdDSA signature ..., encoded using the base-58-btc header and
    alphabet".
    """
    if not isinstance(proof_value, str) or not proof_value.startswith("z"):
        raise ProblemError(
            PROOF_VERIFICATION_ERROR, "proofValue is not a base58-btc Multibase value"
        )
    try:
        return base58.b58decode(proof_value[1:])
    except ValueError as error:
        raise ProblemError(
            PROOF_VERIFICATION_ERROR, f"proofValue is not base58-btc: {error}"
        ) from error


def proof_serialization(hash_data: bytes, signer: Signer) -> bytes:
    """Sign the hash data with Ed25519 (3.2.6 and 3.3.6 Proof Serialization)."""
    proof_bytes = signer.sign(hash_data)
    if len(proof_bytes) != 64:
        raise ValueError("an Ed25519 signature is 64 bytes")
    return proof_bytes


async def proof_verification(
    hash_data: bytes, proof_bytes: bytes, options: dict, *, profile=None
) -> bool:
    """Verify an Ed25519 signature (3.2.7 and 3.3.7 Proof Verification).

    The public key comes from options.verificationMethod, retrieved as in
    Controlled Identifiers v1.0 3.3 for the proof's proofPurpose.
    """
    public_key = await retrieve_public_key(
        options.get("verificationMethod"), options.get("proofPurpose"), profile=profile
    )
    if len(proof_bytes) != 64:
        return False
    try:
        key = Key.from_public_bytes(KeyAlg.ED25519, public_key.raw)
        return bool(key.verify_signature(hash_data, proof_bytes))
    except AskarError:
        return False
