"""The ecdsa-sd-2023 cryptosuite and its functions."""

CRYPTOSUITE = "ecdsa-sd-2023"


async def serialize_sign_data(
    proof_hash: bytes, public_key: bytes, mandatory_hash: bytes
) -> bytes:
    """Serialize the data to sign.

    Spec: 3.5.1 serializeSignData
    https://www.w3.org/TR/vc-di-ecdsa/#serializesigndata
    """
    raise NotImplementedError


async def serialize_base_proof_value(
    base_signature: bytes,
    public_key: bytes,
    hmac_key: bytes,
    signatures: list[bytes],
    mandatory_pointers: list[str],
) -> str:
    """Serialize a base proof value.

    Spec: 3.5.2 serializeBaseProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#serializebaseproofvalue
    """
    raise NotImplementedError


async def parse_base_proof_value(proof_value: str) -> dict:
    """Parse a base proof value.

    Spec: 3.5.3 parseBaseProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#parsebaseproofvalue
    """
    raise NotImplementedError


async def create_disclosure_data(
    document: dict, proof: dict, selective_pointers: list[str]
) -> dict:
    """Create the data needed to derive a proof.

    Spec: 3.5.4 createDisclosureData
    https://www.w3.org/TR/vc-di-ecdsa/#createdisclosuredata
    """
    raise NotImplementedError


async def compress_label_map(label_map: dict) -> dict:
    """Compress a label map.

    Spec: 3.5.5 compressLabelMap
    https://www.w3.org/TR/vc-di-ecdsa/#compresslabelmap
    """
    raise NotImplementedError


async def decompress_label_map(compressed_label_map: dict) -> dict:
    """Decompress a label map.

    Spec: 3.5.6 decompressLabelMap
    https://www.w3.org/TR/vc-di-ecdsa/#decompresslabelmap
    """
    raise NotImplementedError


async def serialize_derived_proof_value(
    base_signature: bytes,
    public_key: bytes,
    signatures: list[bytes],
    label_map: dict,
    mandatory_indexes: list[int],
) -> str:
    """Serialize a derived proof value.

    Spec: 3.5.7 serializeDerivedProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#serializederivedproofvalue
    """
    raise NotImplementedError


async def parse_derived_proof_value(proof_value: str) -> dict:
    """Parse a derived proof value.

    Spec: 3.5.8 parseDerivedProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#parsederivedproofvalue
    """
    raise NotImplementedError


async def create_verify_data(document: dict, proof: dict) -> dict:
    """Create the data needed to verify a derived proof.

    Spec: 3.5.9 createVerifyData
    https://www.w3.org/TR/vc-di-ecdsa/#createverifydata
    """
    raise NotImplementedError


async def create_base_proof(unsecured_document: dict, options: dict) -> dict:
    """Create a base proof.

    Spec: 3.6.1 Create Base Proof (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#create-base-proof-ecdsa-sd-2023
    """
    raise NotImplementedError


async def base_proof_transformation(unsecured_document: dict, options: dict) -> dict:
    """Transform a document for a base proof.

    Spec: 3.6.2 Base Proof Transformation (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-transformation-ecdsa-sd-2023
    """
    raise NotImplementedError


async def base_proof_hashing(
    transformed_document: dict, canonical_proof_config: str
) -> dict:
    """Hash a transformed document for a base proof.

    Spec: 3.6.3 Base Proof Hashing (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-hashing-ecdsa-sd-2023
    """
    raise NotImplementedError


async def base_proof_configuration(options: dict, unsecured_document: dict) -> str:
    """Build the canonical proof configuration for a base proof.

    Spec: 3.6.4 Base Proof Configuration (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-configuration-ecdsa-sd-2023
    """
    raise NotImplementedError


async def base_proof_serialization(hash_data: dict, options: dict) -> str:
    """Sign and serialize a base proof.

    Spec: 3.6.5 Base Proof Serialization (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-serialization-ecdsa-sd-2023
    """
    raise NotImplementedError


async def add_derived_proof(
    document: dict, selective_pointers: list[str], options: dict
) -> dict:
    """Derive a proof that reveals only the selected claims.

    Spec: 3.6.6 Add Derived Proof (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#add-derived-proof-ecdsa-sd-2023
    """
    raise NotImplementedError


async def verify_derived_proof(secured_document: dict) -> dict:
    """Verify a derived proof.

    Spec: 3.6.7 Verify Derived Proof (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#verify-derived-proof-ecdsa-sd-2023
    """
    raise NotImplementedError
