"""Securing and verifying with SD-JWT."""


async def secure_with_sd_jwt(document: dict, options: dict) -> str:
    """Secure a credential or presentation as an SD-JWT.

    Spec: 3.2 With SD-JWT
    https://www.w3.org/TR/vc-jose-cose/#secure-with-sd-jwt
    """
    raise NotImplementedError


async def verify_sd_jwt(token: str, options: dict) -> dict:
    """Verify a credential or presentation secured with SD-JWT.

    Spec: 5.2 Verifying a Credential or Presentation Secured with SD-JWT
    https://www.w3.org/TR/vc-jose-cose/#verifying-a-credential-or-presentation-secured-with-sd-jwt
    """
    raise NotImplementedError
