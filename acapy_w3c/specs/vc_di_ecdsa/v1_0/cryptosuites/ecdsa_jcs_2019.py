"""The ecdsa-jcs-2019 cryptosuite.

Spec: Data Integrity ECDSA Cryptosuites v1.0, 3.3 ecdsa-jcs-2019
https://www.w3.org/TR/vc-di-ecdsa/#ecdsa-jcs-2019
"""

import copy

import rfc8785

from .....common.problems import (
    PROOF_GENERATION_ERROR,
    PROOF_TRANSFORMATION_ERROR,
    PROOF_VERIFICATION_ERROR,
    ProblemError,
)
from ....vc_data_integrity.v1_0.algorithms import is_datetime
from ....vc_data_integrity.v1_0.models import (
    DATA_INTEGRITY_PROOF,
    CryptosuiteResult,
    Signer,
)
from ..algorithms import (
    KEY_TYPES,
    decode_proof_value,
    hash_text,
    multibase_base58btc,
    proof_serialization,
    retrieve_key,
    signer_key_type,
    verify_signature,
)

CRYPTOSUITE = "ecdsa-jcs-2019"


class EcdsaJcs2019:
    """The ecdsa-jcs-2019 cryptosuite instance (3.1 Instantiate Cryptosuite)."""

    name = CRYPTOSUITE
    key_types = KEY_TYPES

    async def create_proof(
        self, unsecured_document: dict, options: dict, signer: Signer
    ) -> dict:
        """3.3.1 Create Proof."""
        return await create_proof(unsecured_document, options, signer)

    async def verify_proof(
        self, unsecured_document: dict, proof: dict, *, profile=None
    ) -> CryptosuiteResult:
        """3.3.2 Verify Proof."""
        return await verify_proof(unsecured_document, proof, profile=profile)


async def create_proof(unsecured_document: dict, options: dict, signer: Signer) -> dict:
    """Create a data integrity proof.

    Spec: 3.3.1 Create Proof (ecdsa-jcs-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#create-proof-ecdsa-jcs-2019
    """
    key_type = signer_key_type(signer)
    # 1: proof is a clone of the options
    proof = copy.deepcopy(options)
    # 2: "If unsecuredDocument.@context is present, set proof.@context to
    # unsecuredDocument.@context"
    if "@context" in unsecured_document:
        proof["@context"] = copy.deepcopy(unsecured_document["@context"])
    # 3: proofConfig, from proof
    proof_config = proof_configuration(proof, PROOF_GENERATION_ERROR)
    # 4: transformedData
    transformed_data = transformation(unsecured_document, options)
    # 5: hashData, with the hash of the signing key's curve
    hash_data = hashing(transformed_data, proof_config, key_type)
    # 6: proofBytes
    proof_bytes = proof_serialization(hash_data, signer)
    # 7: proof.proofValue, base58-btc Multibase
    proof["proofValue"] = multibase_base58btc(proof_bytes)
    # 8
    return proof


async def verify_proof(
    unsecured_document: dict, proof: dict, *, profile=None
) -> CryptosuiteResult:
    """Verify a data integrity proof.

    ``unsecured_document`` is the secured document without the proof being
    verified (step 1); ``proof`` is securedDocument.proof.

    Spec: 3.3.2 Verify Proof (ecdsa-jcs-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#verify-proof-ecdsa-jcs-2019
    """
    try:
        # 1, 2: unsecuredDocument and proofOptions
        unsecured_document = copy.deepcopy(unsecured_document)
        proof_options = {k: v for k, v in proof.items() if k != "proofValue"}
        # 3: proofBytes
        proof_bytes = decode_proof_value(proof.get("proofValue"))
        # 4: the proof's @context starts the document's @context
        if "@context" in proof_options:
            if not starts_with(
                unsecured_document.get("@context"), proof_options["@context"]
            ):
                raise ProblemError(
                    PROOF_VERIFICATION_ERROR,
                    "the document @context does not start with the proof @context",
                )
            unsecured_document["@context"] = copy.deepcopy(proof_options["@context"])
        # 5: transformedData
        transformed_data = transformation(unsecured_document, proof_options)
        # 6: proofConfig
        proof_config = proof_configuration(proof_options, PROOF_VERIFICATION_ERROR)
        # 7: hashData; 3.3.4 hashes by the curve of the verification
        # method's key, so the key is retrieved first
        public_key = await retrieve_key(proof_options, profile=profile)
        hash_data = hashing(transformed_data, proof_config, public_key.algorithm)
        # 8: verified
        verified = proof_verification(hash_data, proof_bytes, public_key)
    except ProblemError as error:
        return CryptosuiteResult(verified=False, errors=[error.problem()])
    # 9
    if not verified:
        return CryptosuiteResult(
            verified=False,
            errors=[
                ProblemError(
                    PROOF_VERIFICATION_ERROR, "the ECDSA signature does not verify"
                ).problem()
            ],
        )
    return CryptosuiteResult(verified=True, verified_document=unsecured_document)


def starts_with(document_context, proof_context) -> bool:
    """Whether the document @context starts with all proof @context values, in order."""
    document_values = (
        document_context if isinstance(document_context, list) else [document_context]
    )
    proof_values = proof_context if isinstance(proof_context, list) else [proof_context]
    return document_values[: len(proof_values)] == proof_values


def transformation(unsecured_document: dict, options: dict) -> str:
    """Transform an unsecured document for hashing.

    Spec: 3.3.3 Transformation (ecdsa-jcs-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#transformation-ecdsa-jcs-2019
    """
    # 1: type and cryptosuite
    if options.get("type") != DATA_INTEGRITY_PROOF or options.get("cryptosuite") != (
        CRYPTOSUITE
    ):
        raise ProblemError(
            PROOF_TRANSFORMATION_ERROR,
            f"options are not a DataIntegrityProof with cryptosuite {CRYPTOSUITE}",
        )
    # 2, 3: JSON Canonicalization Scheme
    return jcs(unsecured_document)


def hashing(
    transformed_document: str, canonical_proof_config: str, key_type: str
) -> bytes:
    """Hash the transformed document and proof configuration.

    Spec: 3.3.4 Hashing (ecdsa-jcs-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#hashing-ecdsa-jcs-2019

    SHA-256 for a P-256 key (32 bytes each), SHA-384 for P-384 (48 bytes).
    """
    # 1: transformedDocumentHash
    transformed_document_hash = hash_text(key_type, transformed_document)
    # 2: proofConfigHash
    proof_config_hash = hash_text(key_type, canonical_proof_config)
    # 3: proofConfigHash followed by transformedDocumentHash
    return proof_config_hash + transformed_document_hash


def proof_configuration(options: dict, error_type: str = PROOF_GENERATION_ERROR) -> str:
    """Build the canonical proof configuration.

    Spec: 3.3.5 Proof Configuration (ecdsa-jcs-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#proof-configuration-ecdsa-jcs-2019
    """
    # 1: a clone of the options
    proof_config = copy.deepcopy(options)
    # 2: type and cryptosuite
    if (
        proof_config.get("type") != DATA_INTEGRITY_PROOF
        or proof_config.get("cryptosuite") != CRYPTOSUITE
    ):
        raise ProblemError(
            error_type,
            f"proof is not a DataIntegrityProof with cryptosuite {CRYPTOSUITE}",
        )
    # 3: created is a valid datetime
    if "created" in proof_config and not is_datetime(proof_config["created"]):
        raise ProblemError(
            error_type, "proof created is not a valid [XMLSCHEMA11-2] datetime"
        )
    # 4, 5
    return jcs(proof_config)


def proof_verification(hash_data: bytes, proof_bytes: bytes, public_key) -> bool:
    """Verify a signature over the hash data.

    Spec: 3.3.7 Proof Verification (ecdsa-jcs-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#proof-verification-ecdsa-jcs-2019
    """
    return verify_signature(public_key, hash_data, proof_bytes)


def jcs(value) -> str:
    """RFC 8785 JSON Canonicalization Scheme, as a string."""
    try:
        return rfc8785.dumps(value).decode("utf-8")
    except (rfc8785.CanonicalizationError, ValueError, TypeError) as error:
        raise ProblemError(
            PROOF_VERIFICATION_ERROR, f"JCS canonicalization failed: {error}"
        ) from error
