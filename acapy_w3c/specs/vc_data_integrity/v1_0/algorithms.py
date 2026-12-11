"""Algorithms for adding and verifying data integrity proofs."""

from .models import ContextValidationResult, VerificationResult


async def add_proof(input_document: dict, cryptosuite: object, options: dict) -> dict:
    """Add a proof to an input document.

    Spec: 4.2 Add Proof
    https://www.w3.org/TR/vc-data-integrity/#add-proof
    """
    raise NotImplementedError


async def add_proof_set_chain(
    secured_document: dict, suite: object, options: dict
) -> dict:
    """Add a proof to a proof set or proof chain.

    Spec: 4.3 Add Proof Set/Chain
    https://www.w3.org/TR/vc-data-integrity/#add-proof-set-chain
    """
    raise NotImplementedError


async def verify_proof(
    media_type: str,
    document_bytes: bytes,
    cryptosuite: object,
    expected_proof_purpose: str | None = None,
    domain: set[str] | None = None,
    challenge: str | None = None,
) -> VerificationResult:
    """Verify the proof on a secured data document.

    Spec: 4.4 Verify Proof
    https://www.w3.org/TR/vc-data-integrity/#verify-proof
    """
    raise NotImplementedError


async def verify_proof_sets_and_chains(secured_document: dict) -> VerificationResult:
    """Verify every proof in a proof set or proof chain.

    Spec: 4.5 Verify Proof Sets and Chains
    https://www.w3.org/TR/vc-data-integrity/#verify-proof-sets-and-chains
    """
    raise NotImplementedError


async def context_validation(
    input_document: dict, known_context: list, recompact: bool
) -> ContextValidationResult:
    """Check that a document only uses known JSON-LD contexts.

    Spec: 4.6 Context Validation
    https://www.w3.org/TR/vc-data-integrity/#context-validation
    """
    raise NotImplementedError
