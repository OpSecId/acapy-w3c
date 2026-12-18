"""The bbs-2023 cryptosuite and its functions."""

CRYPTOSUITE = "bbs-2023"


async def serialize_base_proof_value(
    bbs_signature: bytes,
    bbs_header: bytes,
    public_key: bytes,
    hmac_key: bytes,
    mandatory_pointers: list[str],
) -> str:
    """Serialize a base proof value.

    Spec: 3.2.1 serializeBaseProofValue
    https://www.w3.org/TR/vc-di-bbs/#serializebaseproofvalue
    """
    raise NotImplementedError


async def parse_base_proof_value(proof_value: str) -> dict:
    """Parse a base proof value.

    Spec: 3.2.2 parseBaseProofValue
    https://www.w3.org/TR/vc-di-bbs/#parsebaseproofvalue
    """
    raise NotImplementedError


async def serialize_derived_proof_value(
    bbs_proof: bytes,
    label_map: dict,
    mandatory_indexes: list[int],
    selective_indexes: list[int],
    presentation_header: bytes,
) -> str:
    """Serialize a derived proof value.

    Spec: 3.2.3 serializeDerivedProofValue
    https://www.w3.org/TR/vc-di-bbs/#serializederivedproofvalue
    """
    raise NotImplementedError


async def parse_derived_proof_value(proof_value: str) -> dict:
    """Parse a derived proof value.

    Spec: 3.2.4 parseDerivedProofValue
    https://www.w3.org/TR/vc-di-bbs/#parsederivedproofvalue
    """
    raise NotImplementedError


async def create_base_proof(
    unsecured_document: dict, options: dict, mandatory_pointers: list[str]
) -> dict:
    """Create a base proof.

    Spec: 3.3.1 Create Base Proof (bbs-2023)
    https://www.w3.org/TR/vc-di-bbs/#create-base-proof-bbs-2023
    """
    raise NotImplementedError


async def base_proof_serialization(hash_data: dict, options: dict) -> str:
    """Sign and serialize a base proof.

    Spec: 3.3.2 Base Proof Serialization (bbs-2023)
    https://www.w3.org/TR/vc-di-bbs/#base-proof-serialization-bbs-2023
    """
    raise NotImplementedError


async def add_derived_proof(
    document: dict, selective_pointers: list[str], options: dict
) -> dict:
    """Derive a proof that reveals only the selected claims.

    Spec: 3.3.3 Add Derived Proof (bbs-2023)
    https://www.w3.org/TR/vc-di-bbs/#add-derived-proof-bbs-2023
    """
    raise NotImplementedError


async def derived_proof_serialization(document: dict, proof: dict, options: dict) -> str:
    """Create and serialize a derived proof value.

    Spec: 3.3.4 Derived Proof Serialization
    https://www.w3.org/TR/vc-di-bbs/#derived-proof-serialization
    """
    raise NotImplementedError


async def verify_derived_proof(secured_document: dict) -> dict:
    """Verify a derived proof.

    Spec: 3.3.5 Verify Derived Proof (bbs-2023)
    https://www.w3.org/TR/vc-di-bbs/#verify-derived-proof-bbs-2023
    """
    raise NotImplementedError
