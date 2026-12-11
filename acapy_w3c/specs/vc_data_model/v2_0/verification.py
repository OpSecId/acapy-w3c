"""Verification of verifiable credentials and presentations."""


async def verify(input_media_type: str, input_data: bytes) -> dict:
    """Verify a verifiable credential or verifiable presentation.

    Spec: 7.1 Verification
    https://www.w3.org/TR/vc-data-model-2.0/#verification
    """
    raise NotImplementedError
