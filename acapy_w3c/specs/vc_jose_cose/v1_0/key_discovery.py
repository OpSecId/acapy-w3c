"""Finding the key that verifies a secured credential or presentation.

Spec: 4. Key Discovery
https://www.w3.org/TR/vc-jose-cose/#key-discovery

The verifier is given the candidate verification methods (for example the
test suite's key file). The kid header parameter, when present, must name
one of them; with no kid, the only candidate is used.
"""

from .keys import VerificationMethod


class KeyDiscoveryError(ValueError):
    """No verification key could be found."""


def discover_key(kid, candidates: list[VerificationMethod]) -> VerificationMethod:
    """The verification method a kid names, among the candidates.

    Spec: 4.1.1 kid
    https://www.w3.org/TR/vc-jose-cose/#kid

    "kid MUST be present when the key of the issuer or subject is expressed
    as a DID URL." A kid is matched against each method's id, JWK kid and
    JWK thumbprint (see ``VerificationMethod.key_ids``).
    """
    if isinstance(kid, bytes):
        try:
            kid = kid.decode("utf-8")
        except UnicodeDecodeError as error:
            raise KeyDiscoveryError("kid is not UTF-8") from error
    if kid is None:
        if len(candidates) == 1 and not candidates[0].id.startswith("did:"):
            return candidates[0]
        raise KeyDiscoveryError("no kid, and the key cannot be chosen without one")
    if not isinstance(kid, str):
        raise KeyDiscoveryError("kid is not a string")
    for method in candidates:
        if kid in method.key_ids():
            return method
    raise KeyDiscoveryError(f"kid {kid!r} names none of the known keys")


def check_iss(iss, document: dict) -> None:
    """Check the iss claim against the credential's issuer.

    Spec: 4.1.2 iss
    https://www.w3.org/TR/vc-jose-cose/#iss

    "When issuer value is a string, iss value, if present, MUST match issuer
    value." "When issuer value is an object with an id value, iss value, if
    present, MUST match issuer.id value."
    """
    if iss is None:
        return
    issuer = document.get("issuer")
    issuer_id = issuer.get("id") if isinstance(issuer, dict) else issuer
    if iss != issuer_id:
        raise KeyDiscoveryError(f"iss {iss!r} does not match issuer {issuer_id!r}")
