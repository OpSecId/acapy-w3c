"""The mldsa65-rdfc-2024 cryptosuite: ML-DSA-65, rdfc canonicalization, SHA-384.

Spec: ML-DSA Cryptosuites, in the editor's draft only (w3c/vc-di-quantum-resistant
main 7024c66, 2026-12-14); the First Public Working Draft of 2026-06-16 defines
mldsa44 suites only.
https://w3c.github.io/vc-di-quantum-resistant/#MLDSA_Cryptosuites

Not implemented yet.
"""

CRYPTOSUITE = "mldsa65-rdfc-2024"


async def create_proof(unsecured_document: dict, options: dict) -> dict:
    """Create an ML-DSA data integrity proof.

    Spec: 3.3.1 Create Proof (ML-DSA)
    https://www.w3.org/TR/vc-di-quantum-resistant/#create-proof-ml-dsa
    """
    raise NotImplementedError


async def verify_proof(secured_document: dict) -> dict:
    """Verify an ML-DSA data integrity proof.

    Spec: 3.3.2 Verify Proof (ML-DSA)
    https://www.w3.org/TR/vc-di-quantum-resistant/#verify-proof-ml-dsa
    """
    raise NotImplementedError
