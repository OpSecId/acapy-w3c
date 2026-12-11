"""Algorithms shared by every quantum-resistant cryptosuite."""


async def transformation(unsecured_document: dict, options: dict) -> str:
    """Transform an unsecured document for hashing.

    Spec: 3.1.3 Transformation
    https://www.w3.org/TR/vc-di-quantum-resistant/#TransformationAlg
    """
    raise NotImplementedError


async def hashing(transformed_document: str, canonical_proof_config: str) -> bytes:
    """Hash the transformed document and proof configuration.

    Spec: 3.1.1 Hashing
    https://www.w3.org/TR/vc-di-quantum-resistant/#HashingAlg
    """
    raise NotImplementedError


async def proof_configuration(options: dict) -> str:
    """Build the canonical proof configuration.

    Spec: 3.1.2 Proof Configuration
    https://www.w3.org/TR/vc-di-quantum-resistant/#ProofConfigurationAlg
    """
    raise NotImplementedError


async def proof_serialization(hash_data: bytes, options: dict) -> bytes:
    """Sign the hash data.

    Spec: 3.1.4 Proof Serialization
    https://www.w3.org/TR/vc-di-quantum-resistant/#ProofSerializationAlg
    """
    raise NotImplementedError


async def proof_verification(hash_data: bytes, proof_bytes: bytes, options: dict) -> bool:
    """Verify a signature over the hash data.

    Spec: 3.1.5 Proof Verification
    https://www.w3.org/TR/vc-di-quantum-resistant/#ProofVerificationAlg
    """
    raise NotImplementedError


async def instantiate_cryptosuite(options: dict) -> object:
    """Create a cryptosuite instance for a cryptosuite name.

    Spec: 3.2 Instantiate Cryptosuite
    https://www.w3.org/TR/vc-di-quantum-resistant/#InstantiateCryptosuite
    """
    raise NotImplementedError
