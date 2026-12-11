"""FALCON cryptosuites.

Spec: 3.5 FALCON Cryptosuites
https://www.w3.org/TR/vc-di-quantum-resistant/#Falcon_Cryptosuites

The cryptosuites will register with the VC Data Integrity cryptosuite
registry.
"""

CRYPTOSUITES = (
    "falcon512-rdfc-2024",
    "falcon512-jcs-2024",
    "falcon512-sd-2024",
)


async def create_proof(unsecured_document: dict, options: dict) -> dict:
    """Create a FALCON data integrity proof.

    Spec: 3.5.1 Create Proof (FALCON)
    https://www.w3.org/TR/vc-di-quantum-resistant/#create-proof-falcon
    """
    raise NotImplementedError


async def verify_proof(secured_document: dict) -> dict:
    """Verify a FALCON data integrity proof.

    Spec: 3.5.2 Verify Proof (FALCON)
    https://www.w3.org/TR/vc-di-quantum-resistant/#verify-proof-falcon
    """
    raise NotImplementedError
