"""SLH-DSA cryptosuites.

Spec: 3.4 SLH-DSA Cryptosuites
https://www.w3.org/TR/vc-di-quantum-resistant/#SLHDSA_Cryptosuites

The cryptosuites will register with the VC Data Integrity cryptosuite
registry.
"""

CRYPTOSUITES = (
    "slhdsa128-rdfc-2024",
    "slhdsa128-jcs-2024",
    "slhdsa128-sd-2024",
)


async def create_proof(unsecured_document: dict, options: dict) -> dict:
    """Create an SLH-DSA data integrity proof.

    Spec: 3.4.1 Create Proof (SLH-DSA)
    https://www.w3.org/TR/vc-di-quantum-resistant/#create-proof-slh-dsa
    """
    raise NotImplementedError


async def verify_proof(secured_document: dict) -> dict:
    """Verify an SLH-DSA data integrity proof.

    Spec: 3.4.2 Verify Proof (SLH-DSA)
    https://www.w3.org/TR/vc-di-quantum-resistant/#verify-proof-slh-dsa
    """
    raise NotImplementedError
