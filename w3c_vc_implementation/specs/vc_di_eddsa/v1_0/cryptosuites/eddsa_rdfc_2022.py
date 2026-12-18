"""The eddsa-rdfc-2022 cryptosuite.

Spec: Data Integrity EdDSA Cryptosuites v1.0, 3.2 eddsa-rdfc-2022
https://www.w3.org/TR/vc-di-eddsa/#eddsa-rdfc-2022

RDF Dataset Canonicalization runs in JSON-LD safe mode, so dropped terms
and relative IRIs raise DATA_LOSS_DETECTION_ERROR ("implementations will
detect dataset poisoning by default"; VC Data Integrity 2.4.3).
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
    decode_proof_value,
    multibase_base58btc,
    proof_serialization,
    proof_verification,
    sha256,
)

CRYPTOSUITE = "eddsa-rdfc-2022"


class EddsaRdfc2022:
    """The eddsa-rdfc-2022 cryptosuite instance (3.1 Instantiate Cryptosuite)."""

    name = CRYPTOSUITE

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

    Spec: 3.2.1 Create Proof (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#create-proof-eddsa-rdfc-2022
    """
    # 1: proof is a clone of the options
    proof = copy.deepcopy(options)
    # 2: proofConfig
    proof_config = proof_configuration(
        unsecured_document, options, PROOF_GENERATION_ERROR
    )
    # 3: transformedData
    transformed_data = transformation(unsecured_document, options)
    # 4: hashData
    hash_data = hashing(transformed_data, proof_config)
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

    Spec: 3.2.2 Verify Proof (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#verify-proof-eddsa-rdfc-2022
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
        # 6: hashData
        hash_data = hashing(transformed_data, proof_config)
        # 7: verified
        verified = await proof_verification(
            hash_data, proof_bytes, proof_options, profile=profile
        )
    except ProblemError as error:
        return CryptosuiteResult(verified=False, errors=[error.problem()])
    # 8
    if not verified:
        return CryptosuiteResult(
            verified=False,
            errors=[
                ProblemError(
                    PROOF_VERIFICATION_ERROR, "the EdDSA signature does not verify"
                ).problem()
            ],
        )
    return CryptosuiteResult(verified=True, verified_document=unsecured_document)


def transformation(unsecured_document: dict, options: dict) -> str:
    """Transform an unsecured document for hashing.

    Spec: 3.2.3 Transformation (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#transformation-eddsa-rdfc-2022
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


def hashing(transformed_document: str, canonical_proof_config: str) -> bytes:
    """Hash the transformed document and proof configuration.

    Spec: 3.2.4 Hashing (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#hashing-eddsa-rdfc-2022
    """
    # 1-3: proofConfigHash followed by transformedDocumentHash
    return sha256(canonical_proof_config) + sha256(transformed_document)


def proof_configuration(
    unsecured_document: dict, options: dict, error_type: str = PROOF_GENERATION_ERROR
) -> str:
    """Build the canonical proof configuration.

    Spec: 3.2.5 Proof Configuration (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-rdfc-2022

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


def canonize(document: dict, error_type: str) -> str:
    """RDFC-1.0 in safe mode, with errors mapped to problem types."""
    try:
        return jsonld.canonize(document)
    except jsonld.SafeModeError as error:
        raise ProblemError(DATA_LOSS_DETECTION_ERROR, str(error)) from error
    except (JsonLdError, KeyError, TypeError, ValueError) as error:
        # pyld 3.3.0 raises KeyError on some invalid contexts
        raise ProblemError(error_type, f"JSON-LD processing failed: {error!r}") from error
