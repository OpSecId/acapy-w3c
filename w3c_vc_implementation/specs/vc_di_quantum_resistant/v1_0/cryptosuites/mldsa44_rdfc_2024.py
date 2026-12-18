"""The mldsa44-rdfc-2024 cryptosuite: ML-DSA-44, rdfc canonicalization, SHA-256.

Spec: 3.3 ML-DSA Cryptosuites
https://www.w3.org/TR/vc-di-quantum-resistant/#MLDSA_Cypthersuites

Not implemented yet.
"""

CRYPTOSUITE = "mldsa44-rdfc-2024"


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
