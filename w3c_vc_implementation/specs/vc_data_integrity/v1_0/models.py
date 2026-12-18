"""Data structures of VC Data Integrity 1.0.

Spec: https://www.w3.org/TR/vc-data-integrity/
"""

from dataclasses import dataclass, field
from typing import Protocol

# 3.1 DataIntegrityProof
DATA_INTEGRITY_PROOF = "DataIntegrityProof"


class Signer(Protocol):
    """Signs with the private key of a verification method."""

    verification_method: str

    def sign(self, data: bytes) -> bytes:
        """Sign data."""


@dataclass
class VerificationResult:
    """The result of verifying a proof.

    Spec: 4.4 Verify Proof (verified, verifiedDocument, mediaType, warnings,
    errors) and 4.5 Verify Proof Sets and Chains.
    """

    verified: bool
    verified_document: dict | None = None
    media_type: str | None = None
    warnings: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    # Each proof's result (4.5: verificationResults), with the proof as input
    proofs: list[dict] = field(default_factory=list)


@dataclass
class CryptosuiteResult:
    """A cryptosuite's verify proof result: verified and verifiedDocument."""

    verified: bool
    verified_document: dict | None = None
    errors: list[dict] = field(default_factory=list)


class Cryptosuite(Protocol):
    """A cryptosuite instance (4.1 Processing Model; Instantiate Cryptosuite).

    A suite may also set these attributes. Code that reads them falls back
    to the default when a suite leaves one out.

    - ``proof_type``: the proof type the suite creates. Default
      ``DataIntegrityProof``. A suite with another proof type (such as
      Ed25519Signature2020) is found by that type, not by ``name``.
    - ``context`` and ``proof_type_iri``: for a suite with its own proof type,
      the context that defines it and the IRI that type maps to. Default None.
    - ``key_types``: the multikey types the suite signs with. Default
      Ed25519 only.
    - ``selective_disclosure``: True for a suite that creates base proofs
      for selective disclosure (such as ecdsa-sd-2023). Default False.
    """

    name: str

    async def create_proof(
        self, unsecured_document: dict, options: dict, signer: Signer
    ) -> dict:
        """CreateProof."""

    async def verify_proof(
        self, unsecured_document: dict, proof: dict, *, profile=None
    ) -> CryptosuiteResult:
        """verifyProof, given the secured document split into its parts.

        ``unsecured_document`` is the secured document without the proof
        being verified (for a chained proof, with the proofs it names).
        """
