"""Securing and verifying with COSE."""


async def secure_with_cose(document: dict, options: dict) -> bytes:
    """Secure a credential or presentation as a COSE_Sign1 message.

    Spec: 3.3 With COSE
    https://www.w3.org/TR/vc-jose-cose/#secure-with-cose
    """
    raise NotImplementedError


async def verify_cose(message: bytes, options: dict) -> dict:
    """Verify a credential or presentation secured with COSE.

    Spec: 5.3 Verifying a Credential or Presentation Secured with COSE
    https://www.w3.org/TR/vc-jose-cose/#verifying-a-credential-or-presentation-secured-with-cose
    """
    raise NotImplementedError
