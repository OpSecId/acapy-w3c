"""Finding the key that verifies a secured credential."""


async def discover_key(header: dict, claims: dict) -> dict:
    """Find the verification key from kid, iss, cnf or a controlled identifier document.

    Spec: 4. Key Discovery
    https://www.w3.org/TR/vc-jose-cose/#key_discovery
    """
    raise NotImplementedError
