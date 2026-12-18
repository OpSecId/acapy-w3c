"""The ecdsa-rdfc-2019 cryptosuite.

Spec: Data Integrity ECDSA Cryptosuites v1.0, 3.2 ecdsa-rdfc-2019
https://www.w3.org/TR/vc-di-ecdsa/#ecdsa-rdfc-2019

RDF Dataset Canonicalization runs in JSON-LD safe mode, so dropped terms
and relative IRIs raise DATA_LOSS_DETECTION_ERROR (VC Data Integrity 2.4.3).
"""

import copy

from pyld.jsonld import JsonLdError

from .....common import jsonld
from .....common.problems import (
    DATA_LOSS_DETECTION_ERROR,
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

CRYPTOSUITE = "ecdsa-rdfc-2019"


class EcdsaRdfc2019:
    """The ecdsa-rdfc-2019 cryptosuite instance (3.1 Instantiate Cryptosuite)."""

    name = CRYPTOSUITE
    key_types = KEY_TYPES

    async def create_proof(
        self, unsecured_document: dict, options: dict, signer: Signer
    ) -> dict:
        """3.2.1 Create Proof."""
        return await create_proof(unsecured_document, options, signer)

    async def verify_proof(
        self, unsecured_document: dict, proof: dict, *, profile=None
    ) -> CryptosuiteResult:
        """3.2.2 Verify Proof."""
        return await verify_proof(unsecured_document, proof, profile=profile)


async def create_proof(unsecured_document: dict, options: dict, signer: Signer) -> dict:
    """Create a data integrity proof.

    Spec: 3.2.1 Create Proof (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#create-proof-ecdsa-rdfc-2019
    """
    key_type = signer_key_type(signer)
    # 1: proof is a clone of the options
    proof = copy.deepcopy(options)
    # 2: proofConfig
    proof_config = proof_configuration(
        unsecured_document, options, PROOF_GENERATION_ERROR
    )
    # 3: transformedData
    transformed_data = transformation(unsecured_document, options)
    # 4: hashData, with the hash of the signing key's curve
    hash_data = hashing(transformed_data, proof_config, key_type)
    # 5: proofBytes
    proof_bytes = proof_serialization(hash_data, signer)
    # 6: proof.proofValue, base58-btc Multibase
    proof["proofValue"] = multibase_base58btc(proof_bytes)
    # 7
    return proof


async def verify_proof(
    unsecured_document: dict, proof: dict, *, profile=None
) -> CryptosuiteResult:
    """Verify a data integrity proof.

    ``unsecured_document`` is the secured document without the proof being
    verified (step 1); ``proof`` is securedDocument.proof.

    Spec: 3.2.2 Verify Proof (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#verify-proof-ecdsa-rdfc-2019
    """
    try:
        # 1, 2: unsecuredDocument and proofOptions
        unsecured_document = copy.deepcopy(unsecured_document)
        proof_options = {k: v for k, v in proof.items() if k != "proofValue"}
        # 3: proofBytes
        proof_bytes = decode_proof_value(proof.get("proofValue"))
        # 4: transformedData
        transformed_data = transformation(unsecured_document, proof_options)
        # 5: proofConfig
        proof_config = proof_configuration(
            unsecured_document, proof_options, PROOF_VERIFICATION_ERROR
        )
        # 6: hashData; 3.2.4 hashes by the curve of the verification
        # method's key, so the key is retrieved first
        public_key = await retrieve_key(proof_options, profile=profile)
        hash_data = hashing(transformed_data, proof_config, public_key.algorithm)
        # 7: verified
        verified = proof_verification(hash_data, proof_bytes, public_key)
    except ProblemError as error:
        return CryptosuiteResult(verified=False, errors=[error.problem()])
    # 8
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


def transformation(unsecured_document: dict, options: dict) -> str:
    """Transform an unsecured document for hashing.

    Spec: 3.2.3 Transformation (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#transformation-ecdsa-rdfc-2019
    """
    # 1: type and cryptosuite
    if options.get("type") != DATA_INTEGRITY_PROOF or options.get("cryptosuite") != (
        CRYPTOSUITE
    ):
        raise ProblemError(
            PROOF_TRANSFORMATION_ERROR,
            f"options are not a DataIntegrityProof with cryptosuite {CRYPTOSUITE}",
        )
    # 2, 3: RDF Dataset Canonicalization, serialized as canonical N-Quads
    return canonize(unsecured_document, PROOF_TRANSFORMATION_ERROR)


def hashing(
    transformed_document: str, canonical_proof_config: str, key_type: str
) -> bytes:
    """Hash the transformed document and proof configuration.

    Spec: 3.2.4 Hashing (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#hashing-ecdsa-rdfc-2019

    SHA-256 for a P-256 key (32 bytes each), SHA-384 for P-384 (48 bytes).
    """
    # 1: proofConfigHash
    proof_config_hash = hash_text(key_type, canonical_proof_config)
    # 2: transformedDocumentHash
    transformed_document_hash = hash_text(key_type, transformed_document)
    # 3: proofConfigHash followed by transformedDocumentHash
    return proof_config_hash + transformed_document_hash


def proof_configuration(
    unsecured_document: dict, options: dict, error_type: str = PROOF_GENERATION_ERROR
) -> str:
    """Build the canonical proof configuration.

    Spec: 3.2.5 Proof Configuration (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#proof-configuration-ecdsa-rdfc-2019

    Errors convey PROOF_GENERATION_ERROR, as the algorithm says; when it runs
    inside Verify Proof, they are reported as PROOF_VERIFICATION_ERROR.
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
    # 4: the document's @context
    proof_config["@context"] = unsecured_document.get("@context")
    # 5, 6
    return canonize(proof_config, error_type)


def proof_verification(hash_data: bytes, proof_bytes: bytes, public_key) -> bool:
    """Verify a signature over the hash data.

    Spec: 3.2.7 Proof Verification (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#proof-verification-ecdsa-rdfc-2019
    """
    return verify_signature(public_key, hash_data, proof_bytes)


def canonize(document: dict, error_type: str) -> str:
    """RDFC-1.0 in safe mode, with errors mapped to problem types."""
    try:
        return jsonld.canonize(document)
    except jsonld.SafeModeError as error:
        raise ProblemError(DATA_LOSS_DETECTION_ERROR, str(error)) from error
    except (JsonLdError, KeyError, TypeError, ValueError) as error:
        # pyld 3.3.0 raises KeyError on some invalid contexts
        raise ProblemError(error_type, f"JSON-LD processing failed: {error!r}") from error
