"""The eddsa-rdfc-2022 cryptosuite."""

CRYPTOSUITE = "eddsa-rdfc-2022"


async def create_proof(unsecured_document: dict, options: dict) -> dict:
    """Create a data integrity proof.

    Spec: 3.2.1 Create Proof (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#create-proof-eddsa-rdfc-2022
    """
    raise NotImplementedError


async def verify_proof(secured_document: dict) -> dict:
    """Verify a data integrity proof.

    Spec: 3.2.2 Verify Proof (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#verify-proof-eddsa-rdfc-2022
    """
    raise NotImplementedError


async def transformation(unsecured_document: dict, options: dict) -> str:
    """Transform an unsecured document for hashing.

    Spec: 3.2.3 Transformation (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#transformation-eddsa-rdfc-2022
    """
    raise NotImplementedError


async def hashing(transformed_document: str, canonical_proof_config: str) -> bytes:
    """Hash the transformed document and proof configuration.

    Spec: 3.2.4 Hashing (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#hashing-eddsa-rdfc-2022
    """
    raise NotImplementedError


async def proof_configuration(unsecured_document: dict, options: dict) -> str:
    """Build the canonical proof configuration.

    Spec: 3.2.5 Proof Configuration (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-rdfc-2022
    """
    raise NotImplementedError


async def proof_serialization(hash_data: bytes, options: dict) -> bytes:
    """Sign the hash data.

    Spec: 3.2.6 Proof Serialization (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#proof-serialization-eddsa-rdfc-2022
    """
    raise NotImplementedError


async def proof_verification(hash_data: bytes, proof_bytes: bytes, options: dict) -> bool:
    """Verify a signature over the hash data.

    Spec: 3.2.7 Proof Verification (eddsa-rdfc-2022)
    https://www.w3.org/TR/vc-di-eddsa/#proof-verification-eddsa-rdfc-2022
    """
    raise NotImplementedError
