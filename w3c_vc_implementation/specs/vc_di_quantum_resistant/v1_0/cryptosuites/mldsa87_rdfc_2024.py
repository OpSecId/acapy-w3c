"""The mldsa87-rdfc-2024 cryptosuite: ML-DSA-87, rdfc canonicalization, SHA-512.

Spec: none yet. The editor's draft (w3c/vc-di-quantum-resistant main 7024c66,
2026-12-14) lists this suite in its ML-DSA Cryptosuites table inside an HTML
comment, so neither the editor's draft nor the First Public Working Draft
defines it.
https://w3c.github.io/vc-di-quantum-resistant/#MLDSA_Cryptosuites

Not implemented yet.
"""

CRYPTOSUITE = "mldsa87-rdfc-2024"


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
