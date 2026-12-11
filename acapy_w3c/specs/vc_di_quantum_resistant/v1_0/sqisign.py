"""SQIsign cryptosuites.

Spec: 3.6 SQIsign Cryptosuites
https://www.w3.org/TR/vc-di-quantum-resistant/#SQISign_Cryptosuites

The cryptosuites will register with the VC Data Integrity cryptosuite
registry.
"""

CRYPTOSUITES = (
    "sqisign1-rdfc-2024",
    "sqisign1-jcs-2024",
)


async def create_proof(unsecured_document: dict, options: dict) -> dict:
    """Create a SQIsign data integrity proof.

    Spec: 3.6.1 Create Proof (SQIsign)
    https://www.w3.org/TR/vc-di-quantum-resistant/#create-proof-sqisign
    """
    raise NotImplementedError


async def verify_proof(secured_document: dict) -> dict:
    """Verify a SQIsign data integrity proof.

    Spec: 3.6.2 Verify Proof (SQIsign)
    https://www.w3.org/TR/vc-di-quantum-resistant/#verify-proof-sqisign
    """
    raise NotImplementedError
