"""The ecdsa-rdfc-2019 cryptosuite."""

CRYPTOSUITE = "ecdsa-rdfc-2019"


async def create_proof(unsecured_document: dict, options: dict) -> dict:
    """Create a data integrity proof.

    Spec: 3.2.1 Create Proof (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#create-proof-ecdsa-rdfc-2019
    """
    raise NotImplementedError


async def verify_proof(secured_document: dict) -> dict:
    """Verify a data integrity proof.

    Spec: 3.2.2 Verify Proof (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#verify-proof-ecdsa-rdfc-2019
    """
    raise NotImplementedError


async def transformation(unsecured_document: dict, options: dict) -> str:
    """Transform an unsecured document for hashing.

    Spec: 3.2.3 Transformation (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#transformation-ecdsa-rdfc-2019
    """
    raise NotImplementedError


async def hashing(transformed_document: str, canonical_proof_config: str) -> bytes:
    """Hash the transformed document and proof configuration.

    Spec: 3.2.4 Hashing (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#hashing-ecdsa-rdfc-2019
    """
    raise NotImplementedError


async def proof_configuration(options: dict) -> str:
    """Build the canonical proof configuration.

    Spec: 3.2.5 Proof Configuration (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#proof-configuration-ecdsa-rdfc-2019
    """
    raise NotImplementedError


async def proof_serialization(hash_data: bytes, options: dict) -> bytes:
    """Sign the hash data.

    Spec: 3.2.6 Proof Serialization (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#proof-serialization-ecdsa-rdfc-2019
    """
    raise NotImplementedError


async def proof_verification(hash_data: bytes, proof_bytes: bytes, options: dict) -> bool:
    """Verify a signature over the hash data.

    Spec: 3.2.7 Proof Verification (ecdsa-rdfc-2019)
    https://www.w3.org/TR/vc-di-ecdsa/#proof-verification-ecdsa-rdfc-2019
    """
    raise NotImplementedError
