"""Validation after verification."""


async def validate(document: dict, options: dict) -> dict:
    """Validate a verified credential or presentation.

    Spec: 5.4 Validation
    https://www.w3.org/TR/vc-jose-cose/#validation
    """
    raise NotImplementedError
