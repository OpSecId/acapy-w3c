"""The Ed25519Signature2020 cryptographic suite.

Spec: Data Integrity EdDSA Cryptosuites v1.0, Appendix A The
Ed25519Signature2020 Suite
https://www.w3.org/TR/vc-di-eddsa/#the-ed25519signature2020-suite

"`Ed25519Signature2020` is an earlier version of a cryptographic suite for
use of the EdDSA algorithm and Curve25519." Its proofs have the type
``Ed25519Signature2020`` and no ``cryptosuite``; the terms are defined by
the context https://w3id.org/security/suites/ed25519-2020/v1, which an
issuer injects when the document does not map them (VC Data Integrity,
2.4.2 Context Injection).

RDF Dataset Canonicalization runs in JSON-LD safe mode, as for
eddsa-rdfc-2022.
"""

import copy

from aries_askar import AskarError, Key, KeyAlg

from .....common import jsonld
from .....common.problems import (
    INVALID_VERIFICATION_METHOD,
    PROOF_GENERATION_ERROR,
    PROOF_TRANSFORMATION_ERROR,
    PROOF_VERIFICATION_ERROR,
    ProblemError,
)
from .....common.verification_method import retrieve_verification_method
from ....vc_data_integrity.v1_0.algorithms import is_datetime
from ....vc_data_integrity.v1_0.models import CryptosuiteResult, Signer
from ..algorithms import (
    decode_proof_value,
    multibase_base58btc,
    proof_serialization,
    sha256,
)
from .eddsa_rdfc_2022 import canonize

PROOF_TYPE = "Ed25519Signature2020"
VERIFICATION_METHOD_TYPE = "Ed25519VerificationKey2020"
CONTEXT = jsonld.ED25519_2020_V1
# The expanded IRI of the proof type, to tell whether a context maps it
PROOF_TYPE_IRI = "https://w3id.org/security#Ed25519Signature2020"
# A.1.1.1: "the two-byte prefix 0xed01, ... followed by the 32-byte public
# key data"
ED25519_PUB_HEADER = b"\xed\x01"


class Ed25519Signature2020:
    """The Ed25519Signature2020 cryptographic suite.

    It is registered by its proof type (``proof_type``), since its proofs
    carry no ``cryptosuite``; ``context`` is the context that defines its
    terms.
    """

    name = PROOF_TYPE
    proof_type = PROOF_TYPE
    context = CONTEXT
    proof_type_iri = PROOF_TYPE_IRI

    async def create_proof(
        self, unsecured_document: dict, options: dict, signer: Signer
    ) -> dict:
        """A.2.1.1 Add Proof (Ed25519Signature2020)."""
        return await create_proof(unsecured_document, options, signer)

    async def verify_proof(
        self, unsecured_document: dict, proof: dict, *, profile=None
    ) -> CryptosuiteResult:
        """A.2.1.2 Verify Proof (Ed25519Signature2020)."""
        return await verify_proof(unsecured_document, proof, profile=profile)


async def create_proof(unsecured_document: dict, options: dict, signer: Signer) -> dict:
    """Create an Ed25519Signature2020 proof.

    Spec: A.2.1.1 Add Proof (Ed25519Signature2020)
    https://www.w3.org/TR/vc-di-eddsa/#add-proof-ed25519signature2020

    "To generate a proof, the algorithm in Section 4.1: Add Proof in the
    Data Integrity [[VC-DATA-INTEGRITY]] specification MUST be executed",
    with this suite's transformation, hashing and proof serialization. The
    steps are those of that algorithm's createProof.
    """
    # The proof is a clone of the options
    proof = copy.deepcopy(options)
    proof_config = proof_configuration(
        unsecured_document, options, PROOF_GENERATION_ERROR
    )
    transformed_data = transformation(unsecured_document, options)
    hash_data = hashing(transformed_data, proof_config)
    # A.2.1.6 Proof Serialization: "proofBytes will be exactly 64 bytes"
    proof_bytes = proof_serialization(hash_data, signer)
    # A.1.2.1: proofValue is "encoded using the base-58-btc header and
    # alphabet"
    proof["proofValue"] = multibase_base58btc(proof_bytes)
    return proof


async def verify_proof(
    unsecured_document: dict, proof: dict, *, profile=None
) -> CryptosuiteResult:
    """Verify an Ed25519Signature2020 proof.

    ``unsecured_document`` is the secured document without the proof being
    verified; ``proof`` is securedDocument.proof.

    Spec: A.2.1.2 Verify Proof (Ed25519Signature2020)
    https://www.w3.org/TR/vc-di-eddsa/#verify-proof-ed25519signature2020
    """
    try:
        unsecured_document = copy.deepcopy(unsecured_document)
        proof_options = {k: v for k, v in proof.items() if k != "proofValue"}
        check_proof(proof_options)
        proof_bytes = decode_proof_value(proof.get("proofValue"))
        # A.2.1.6: a signature "will be exactly 64 bytes in size"
        if len(proof_bytes) != 64:
            raise ProblemError(
                PROOF_VERIFICATION_ERROR,
                f"proofValue is {len(proof_bytes)} bytes; an Ed25519 signature is 64",
            )
        transformed_data = transformation(unsecured_document, proof_options)
        proof_config = proof_configuration(
            unsecured_document, proof_options, PROOF_VERIFICATION_ERROR
        )
        hash_data = hashing(transformed_data, proof_config)
        verified = await proof_verification(
            hash_data, proof_bytes, proof_options, profile=profile
        )
    except ProblemError as error:
        return CryptosuiteResult(verified=False, errors=[error.problem()])
    if not verified:
        return CryptosuiteResult(
            verified=False,
            errors=[
                ProblemError(
                    PROOF_VERIFICATION_ERROR, "the Ed25519 signature does not verify"
                ).problem()
            ],
        )
    return CryptosuiteResult(verified=True, verified_document=unsecured_document)


def check_proof(proof: dict) -> None:
    """Check the proof representation.

    Spec: A.1.2.1 Ed25519Signature2020
    https://www.w3.org/TR/vc-di-eddsa/#ed25519signature2020

    "The `verificationMethod` property of the proof MUST be a URL", "The
    `created` property of the proof MUST be an [[XMLSCHEMA11-2]] formatted
    date string" and "The `proofPurpose` property of the proof MUST be a
    string". The type is checked by the transformation.
    """
    method = proof.get("verificationMethod")
    if not isinstance(method, str) or ":" not in method:
        raise ProblemError(
            PROOF_VERIFICATION_ERROR, "proof.verificationMethod is not a URL"
        )
    if not is_datetime(proof.get("created")):
        raise ProblemError(
            PROOF_VERIFICATION_ERROR,
            "proof.created is not an [XMLSCHEMA11-2] date string",
        )
    if not isinstance(proof.get("proofPurpose"), str):
        raise ProblemError(PROOF_VERIFICATION_ERROR, "proof.proofPurpose is not a string")


def transformation(unsecured_document: dict, options: dict) -> str:
    """Transform an unsecured document for hashing.

    Spec: A.2.1.3 Transformation (Ed25519Signature2020)
    https://www.w3.org/TR/vc-di-eddsa/#transformation-ed25519signature2020

    The options are said to contain a ``cryptosuite``, but the proof format
    (A.1.2.1) has none, and Hashing and Proof Configuration say it "MAY" be
    present: only the type is checked.
    """
    # 1: "If options.type is not set to the string Ed25519Signature2020, an
    # error MUST be raised"
    if options.get("type") != PROOF_TYPE:
        raise ProblemError(
            PROOF_TRANSFORMATION_ERROR, f"options.type is not {PROOF_TYPE}"
        )
    # 2, 3: Universal RDF Dataset Canonicalization, serialized
    return canonize(unsecured_document, PROOF_TRANSFORMATION_ERROR)


def hashing(transformed_document: str, canonical_proof_config: str) -> bytes:
    """Hash the transformed document and proof configuration.

    Spec: A.2.1.4 Hashing (Ed25519Signature2020)
    https://www.w3.org/TR/vc-di-eddsa/#hashing-ed25519signature2020

    SHA-256 of each; hashData is proofConfigHash followed by
    transformedDocumentHash.
    """
    return sha256(canonical_proof_config) + sha256(transformed_document)


def proof_configuration(
    unsecured_document: dict, options: dict, error_type: str = PROOF_GENERATION_ERROR
) -> str:
    """Build the canonical proof configuration.

    Spec: A.2.1.5 Proof Configuration (Ed25519Signature2020)
    https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-ed25519signature2020

    Errors convey PROOF_GENERATION_ERROR, as the algorithm says; when it runs
    inside Verify Proof, they are reported as PROOF_VERIFICATION_ERROR.
    """
    # 1: a clone of the options
    proof_config = copy.deepcopy(options)
    # 2: the type
    if proof_config.get("type") != PROOF_TYPE:
        raise ProblemError(error_type, f"proof type is not {PROOF_TYPE}")
    # 3: created, if present, is a valid datetime
    if "created" in proof_config and not is_datetime(proof_config["created"]):
        raise ProblemError(
            error_type, "proof created is not a valid [XMLSCHEMA11-2] datetime"
        )
    # 4: the document's @context
    proof_config["@context"] = unsecured_document.get("@context")
    # 5, 6
    return canonize(proof_config, error_type)


async def proof_verification(
    hash_data: bytes, proof_bytes: bytes, options: dict, *, profile=None
) -> bool:
    """Verify the Ed25519 signature.

    Spec: A.2.1.7 Proof Verification (Ed25519Signature2020)
    https://www.w3.org/TR/vc-di-eddsa/#proof-verification-ed25519signature2020

    The public key is retrieved as in Controlled Identifiers v1.0 3.3, for
    the proof's proofPurpose ("MUST match the verification relationship
    expressed by the verification method controller", A.1.2.1).
    """
    method, _ = await retrieve_verification_method(
        options.get("verificationMethod"), options.get("proofPurpose"), profile=profile
    )
    public_key = ed25519_verification_key_2020(method)
    try:
        key = Key.from_public_bytes(KeyAlg.ED25519, public_key)
        return bool(key.verify_signature(hash_data, proof_bytes))
    except AskarError:
        return False


def ed25519_verification_key_2020(method: dict) -> bytes:
    """The raw public key of an Ed25519VerificationKey2020 verification method.

    Spec: A.1.1.1 Ed25519VerificationKey2020
    https://www.w3.org/TR/vc-di-eddsa/#ed25519verificationkey2020

    "Dereferencing the `verificationMethod` MUST result in an object
    containing a `type` property with the value set to
    `Ed25519VerificationKey2020`" (A.1.2.1). The did:key method lets a
    resolver express the same verification method, with the same id,
    controller and publicKeyMultibase, as Multikey or as
    Ed25519VerificationKey2020 (its ``publicKeyFormat`` option); this
    plugin's did:key driver always uses Multikey, so a Multikey method of a
    did:key DID is read as its Ed25519VerificationKey2020 form. Any other
    type is refused.

    "The `publicKeyMultibase` value ... MUST start with the base-58-btc
    prefix (`z`)" and decode to 0xed01 and 32 bytes; "Any other encoding
    MUST NOT be allowed."
    """
    method_type = method.get("type")
    did_key_multikey = method_type == "Multikey" and str(method.get("id", "")).startswith(
        "did:key:"
    )
    if method_type != VERIFICATION_METHOD_TYPE and not did_key_multikey:
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            f"verification method type {method_type!r} is not {VERIFICATION_METHOD_TYPE}",
        )
    # "The `controller` of the verification method MUST be a URL."
    controller = method.get("controller")
    if not isinstance(controller, str) or ":" not in controller:
        raise ProblemError(
            INVALID_VERIFICATION_METHOD, "the verification method controller is not a URL"
        )
    value = method.get("publicKeyMultibase")
    if not isinstance(value, str) or not value.startswith("z"):
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            "publicKeyMultibase is not a base-58-btc Multibase value",
        )
    try:
        decoded = decode_proof_value(value)
    except ProblemError as error:
        raise ProblemError(INVALID_VERIFICATION_METHOD, error.detail) from error
    if not decoded.startswith(ED25519_PUB_HEADER) or len(decoded) != 34:
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            "publicKeyMultibase is not 0xed01 followed by a 32-byte Ed25519 key",
        )
    return decoded[2:]
