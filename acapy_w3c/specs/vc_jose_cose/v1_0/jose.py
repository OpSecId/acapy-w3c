"""Securing and verifying with JOSE."""


async def secure_with_jose(document: dict, options: dict) -> str:
    """Secure a credential or presentation as a JWS.

    Spec: 3.1 With JOSE
    https://www.w3.org/TR/vc-jose-cose/#secure-with-jose
    """
    raise NotImplementedError


async def verify_jose(token: str, options: dict) -> dict:
    """Verify a credential or presentation secured with JOSE.

    Spec: 5.1 Verifying a Credential or Presentation Secured with JOSE
    https://www.w3.org/TR/vc-jose-cose/#verifying-a-credential-or-presentation-secured-with-jose
    """
    raise NotImplementedError
