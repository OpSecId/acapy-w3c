"""Data models for VC Data Integrity 1.0.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from ....common.models import SpecModel


class Proof(SpecModel):
    """A data integrity proof.

    Spec: 2.1 Proofs
    https://www.w3.org/TR/vc-data-integrity/#proofs
    """


class DataIntegrityProof(SpecModel):
    """A proof of type DataIntegrityProof.

    Spec: 3.1 DataIntegrityProof
    https://www.w3.org/TR/vc-data-integrity/#dataintegrityproof
    """


class VerificationResult(SpecModel):
    """The result of verifying a proof.

    Spec: 4.4 Verify Proof
    https://www.w3.org/TR/vc-data-integrity/#verify-proof
    """


class ContextValidationResult(SpecModel):
    """The result of context validation.

    Spec: 4.6 Context Validation
    https://www.w3.org/TR/vc-data-integrity/#context-validation
    """


class ProcessingError(SpecModel):
    """An error raised by an algorithm.

    Spec: 4.7 Processing Errors
    https://www.w3.org/TR/vc-data-integrity/#processing-errors
    """
