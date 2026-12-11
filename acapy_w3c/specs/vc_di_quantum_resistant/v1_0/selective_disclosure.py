"""Selective disclosure (-sd-) cryptosuite algorithms."""


async def create_base_proof(unsecured_document: dict, options: dict) -> dict:
    """Create a selective disclosure base proof.

    Spec: 3.7.1 Create Selective Disclosure Base Proof
    https://www.w3.org/TR/vc-di-quantum-resistant/#SD-Base
    """
    raise NotImplementedError


async def add_derived_proof(
    document: dict, selective_pointers: list[str], options: dict
) -> dict:
    """Derive a proof that reveals only the selected claims.

    Spec: 3.7.5 Add Derived Proof Selective Disclosure
    https://www.w3.org/TR/vc-di-quantum-resistant/#SD-Derived
    """
    raise NotImplementedError


async def verify_derived_proof(secured_document: dict) -> dict:
    """Verify a derived selective disclosure proof.

    Spec: 3.7.9 Verify Derived Proof Selective Disclosure
    https://www.w3.org/TR/vc-di-quantum-resistant/#SD-Verify-Derived
    """
    raise NotImplementedError
