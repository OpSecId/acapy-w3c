"""Algorithms for generating and verifying witness lists."""


async def generate_witness_list(hashes: list[bytes], witness_length: int = 128) -> dict:
    """Generate a witness seed and encoded witnesses for credential hashes.

    Spec: 5.1 Generate Witness List
    https://www.w3.org/TR/vc-forgery-defense/#generate-witness-list
    """
    raise NotImplementedError


async def generate_witness_list_credential(
    hashes: list[bytes], witness_length: int = 128
) -> dict:
    """Wrap a generated witness list in a credential.

    Spec: 5.2 Generate Witness List Credential
    https://www.w3.org/TR/vc-forgery-defense/#generate-witness-list-credential
    """
    raise NotImplementedError


async def verify_witness(
    witness_list_credential: dict, credential_hash: bytes, witness_index: int
) -> bool:
    """Verify a credential's witness against a witness list credential.

    Spec: 5.3 Verify a Credential Witness
    https://www.w3.org/TR/vc-forgery-defense/#verify-witness
    """
    raise NotImplementedError
