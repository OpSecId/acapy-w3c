"""ML-DSA cryptosuites.

Spec: 3.3 ML-DSA Cryptosuites
https://www.w3.org/TR/vc-di-quantum-resistant/#MLDSA_Cypthersuites

The cryptosuites will register with the VC Data Integrity cryptosuite
registry.
"""

CRYPTOSUITES = (
    "mldsa44-rdfc-2024",
    "mldsa44-jcs-2024",
    "mldsa44-sd-2024",
)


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
