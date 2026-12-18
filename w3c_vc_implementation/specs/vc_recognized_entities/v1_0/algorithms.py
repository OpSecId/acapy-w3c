"""Algorithms for discovering and validating recognition."""


async def credential_based_discovery(verifiable_credential: dict) -> list[dict]:
    """Find the chain of recognized entity credentials through recognizedIn.

    Spec: 4.1 Credential-based Discovery
    https://www.w3.org/TR/vc-recognized-entities/#credential-based-discovery
    """
    raise NotImplementedError


async def identifier_based_discovery(verifiable_credential: dict) -> list[dict]:
    """Find recognition information through the issuer's identifier.

    Spec: 4.2 Identifier-based Discovery
    https://www.w3.org/TR/vc-recognized-entities/#identifier-based-discovery
    """
    raise NotImplementedError


async def recognition_validation(
    chain: list[dict],
    action: str,
    recognized_issuers: list[str],
    evaluation_date_time: str,
    max_duration: float,
) -> dict:
    """Decide whether a chain establishes that an issuer is recognized.

    Spec: 4.3 Recognition Validation
    https://www.w3.org/TR/vc-recognized-entities/#recognition-validation
    """
    raise NotImplementedError


async def credential_validation(verifiable_credential: dict, options: dict) -> bool:
    """Run the credential validators of a recognized action.

    Spec: 4.4 Credential Validation
    https://www.w3.org/TR/vc-recognized-entities/#credential-validation
    """
    raise NotImplementedError
