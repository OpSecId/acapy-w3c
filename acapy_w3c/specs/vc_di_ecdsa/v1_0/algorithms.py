"""Parts shared by the ECDSA cryptosuites.

Spec: Data Integrity ECDSA Cryptosuites v1.0
https://www.w3.org/TR/vc-di-ecdsa/
"""

import hashlib

import base58
from aries_askar import AskarError, Key

from ....common import multikey
from ....common.problems import (
    PROOF_GENERATION_ERROR,
    PROOF_VERIFICATION_ERROR,
    ProblemError,
)
from ....common.verification_method import PublicKey, retrieve_public_key
from ...vc_data_integrity.v1_0.algorithms import CRYPTOSUITES
from ...vc_data_integrity.v1_0.models import DATA_INTEGRITY_PROOF, Signer

# 2.1.1 Multikey: P-256 (0x1200) and P-384 (0x1201) public keys
KEY_TYPES = (multikey.P256, multikey.P384)

# 3.2.4 and 3.3.4 Hashing: SHA-256 for P-256 and SHA-384 for P-384
HASHES = {multikey.P256: hashlib.sha256, multikey.P384: hashlib.sha384}

# 3.2.6 and 3.3.6 Proof Serialization: "proofBytes will be exactly 64 bytes
# in size for a P-256 key, and 96 bytes in size for a P-384 key"
SIGNATURE_SIZES = {multikey.P256: 64, multikey.P384: 96}

NAMES = ("ecdsa-rdfc-2019", "ecdsa-jcs-2019", "ecdsa-sd-2023")


def instantiate_cryptosuite(options: dict):
    """Create a cryptosuite instance for a cryptosuite name.

    Spec: 3.1 Instantiate Cryptosuite
    https://www.w3.org/TR/vc-di-ecdsa/#instantiate-cryptosuite

    The instances are registered with VC Data Integrity, which looks them
    up for Add Proof and Verify Proof; this returns the same instance.
    """
    # 1, 2: an empty cryptosuite unless options.type is DataIntegrityProof
    if not isinstance(options, dict) or options.get("type") != DATA_INTEGRITY_PROOF:
        return None
    # 3, 4: ecdsa-rdfc-2019, ecdsa-jcs-2019 or ecdsa-sd-2023
    name = options.get("cryptosuite")
    return CRYPTOSUITES.get(name) if name in NAMES else None


def hash_text(key_type: str, text: str) -> bytes:
    """SHA-256 (P-256) or SHA-384 (P-384) of a string's UTF-8 encoding.

    "Whenever this algorithm encodes strings, it MUST use UTF-8 encoding."
    """
    return HASHES[key_type](text.encode("utf-8")).digest()


def signer_key_type(signer: Signer, key_types=KEY_TYPES) -> str:
    """The signer's key type; a key of another type is a generation error."""
    key_type = getattr(signer, "key_type", None)
    if key_type not in key_types:
        raise ProblemError(
            PROOF_GENERATION_ERROR,
            f"the signing key is {key_type or 'unknown'}, not {' or '.join(key_types)}",
        )
    return key_type


def multibase_base58btc(data: bytes) -> str:
    """A base58-btc Multibase value (header z)."""
    return "z" + base58.b58encode(data).decode()


def decode_proof_value(proof_value) -> bytes:
    """Multibase-decode a base58-btc proofValue.

    2.2.1 DataIntegrityProof: "The proofValue property of the proof MUST be a
    detached ECDSA signature produced according to [FIPS-186-5], encoded
    using the base-58-btc header and alphabet".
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
    """Sign the hash data with ECDSA (3.2.6 and 3.3.6 Proof Serialization).

    The signer hashes with SHA-256 for P-256 and SHA-384 for P-384.
    """
    key_type = signer_key_type(signer)
    proof_bytes = signer.sign(hash_data)
    if len(proof_bytes) != SIGNATURE_SIZES[key_type]:
        raise ProblemError(
            PROOF_GENERATION_ERROR,
            f"a {key_type} signature is {SIGNATURE_SIZES[key_type]} bytes",
        )
    return proof_bytes


async def retrieve_key(options: dict, *, profile=None, key_types=KEY_TYPES) -> PublicKey:
    """The public key of options.verificationMethod for options.proofPurpose.

    Retrieved as in Controlled Identifiers v1.0 3.3; 2.1.1 Multikey: a key
    other than P-256 or P-384 is an error.
    """
    return await retrieve_public_key(
        options.get("verificationMethod"),
        options.get("proofPurpose"),
        profile=profile,
        key_types=key_types,
    )


def verify_signature(public_key: PublicKey, data: bytes, signature: bytes) -> bool:
    """Verify an ECDSA signature over data (3.2.7 and 3.3.7 Proof Verification).

    "The hash algorithm used MUST be SHA-256 for a P-256 key and SHA-384 for
    a P-384 key" (Askar picks it by the key's curve).
    """
    if len(signature) != SIGNATURE_SIZES.get(public_key.algorithm):
        return False
    alg = multikey.KEY_TYPES[public_key.algorithm][0]
    try:
        key = Key.from_public_bytes(alg, public_key.raw)
        return bool(key.verify_signature(data, signature))
    except AskarError:
        return False
