"""Securing and verifying with JOSE.

Spec: 3.1 With JOSE and 5.1 Verifying a Credential or Presentation Secured
with JOSE
https://www.w3.org/TR/vc-jose-cose/#with-jose

"Implementations MUST support the JWS compact serialization." The JWS
Payload is the credential or presentation itself.
"""

import base64
import json
import re
from dataclasses import dataclass

from . import media_types
from .key_discovery import KeyDiscoveryError, discover_key
from .keys import ALGORITHMS, VerificationMethod, sign, verify
from .validation import (
    SecuringError,
    VerificationResult,
    check_securable,
    parse_json_object,
    to_json_bytes,
    validate,
)

BASE64URL = re.compile(r"[A-Za-z0-9_-]*")


def b64url(data: bytes) -> str:
    """Base64url without padding (RFC 7515 2)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode base64url without padding; anything else is an error."""
    if not isinstance(text, str) or not BASE64URL.fullmatch(text) or len(text) % 4 == 1:
        raise SecuringError("a JWS part is not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass
class Jws:
    """A decoded JWS in compact serialization."""

    header: dict
    payload: bytes
    signing_input: bytes
    signature: bytes

    @property
    def kid(self):
        """The kid header parameter."""
        return self.header.get("kid")


def decode_jws(token) -> Jws:
    """Decode a JWS compact serialization (RFC 7515 7.1), without verifying it."""
    if not isinstance(token, str):
        raise SecuringError("a JWS is a string")
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise SecuringError("not a JWS compact serialization (three parts)")
    try:
        header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise SecuringError(f"the JWS header is not JSON: {error}") from error
    if not isinstance(header, dict):
        raise SecuringError("the JWS header is not a JSON object")
    return Jws(
        header,
        b64url_decode(parts[1]),
        f"{parts[0]}.{parts[1]}".encode("ascii"),
        b64url_decode(parts[2]),
    )


def check_header(header: dict, securing: media_types.Securing) -> None:
    """Check the JOSE header parameters of a secured document.

    - alg: a signature algorithm; "none" (an unsecured JWS) is refused.
    - crit: "If any of the listed extension Header Parameters are not
      understood and supported by the recipient, then the JWS is invalid"
      (RFC 7515 4.1.11); this implementation understands none.
    - typ and cty: 3.1.1, 3.1.2, 3.2.1, 3.2.2 name vc+jwt, vp+jwt,
      vc+sd-jwt, vp+sd-jwt and vc or vp; other values are refused.
    """
    alg = header.get("alg")
    if alg not in ALGORITHMS:
        raise SecuringError(f"alg {alg!r} is not a supported signature algorithm")
    if "crit" in header:
        raise SecuringError(f"crit names extensions not understood: {header['crit']!r}")
    if "typ" in header and not media_types.same_media_type(
        header["typ"], securing.media_type
    ):
        raise SecuringError(f"typ {header['typ']!r} is not {securing.typ}")
    if "cty" in header and not media_types.same_media_type(
        header["cty"], securing.content_type
    ):
        raise SecuringError(f"cty {header['cty']!r} is not {securing.cty}")


def encode_jws(header: dict, payload: bytes, method: VerificationMethod) -> str:
    """Sign a JWS in compact serialization (RFC 7515 5.1)."""
    signing_input = f"{b64url(to_json_bytes(header))}.{b64url(payload)}"
    signature = sign(method, header["alg"], signing_input.encode("ascii"))
    return f"{signing_input}.{b64url(signature)}"


def protected_header(securing: media_types.Securing, method: VerificationMethod) -> dict:
    """The JOSE header of a secured document.

    kid is the verification method id: 4.1.1 "kid MUST be present when the
    key of the issuer or subject is expressed as a DID URL", and 4.2, when
    iss is absent, "the kid MUST be an absolute URL" to a verification
    method.
    """
    return {
        "alg": method.algorithm,
        "kid": method.id,
        "typ": securing.typ,
        "cty": securing.cty,
    }


def verify_jws(token, securing, candidates: list[VerificationMethod]) -> tuple[Jws, dict]:
    """Verify a JWS (RFC 7515 5.2) and return it with its claims."""
    jws = decode_jws(token)
    check_header(jws.header, securing)
    try:
        method = discover_key(jws.kid, candidates)
    except KeyDiscoveryError as error:
        raise SecuringError(str(error)) from error
    if not verify(method, jws.header["alg"], jws.signing_input, jws.signature):
        raise SecuringError("the JWS signature does not verify")
    return jws, parse_json_object(jws.payload)


def secure_with_jose(document: dict, method: VerificationMethod, kind: str) -> str:
    """Secure a credential or presentation as a JWS.

    Spec: 3.1.1 Securing JSON-LD Verifiable Credentials with JOSE and 3.1.2
    Securing JSON-LD Verifiable Presentations with JOSE
    https://www.w3.org/TR/vc-jose-cose/#securing-with-jose

    "A conforming JWS issuer implementation MUST use RFC7515 to secure this
    media type."
    """
    securing = media_types.SECURING[(media_types.JOSE, kind)]
    check_securable(document, kind)
    return encode_jws(protected_header(securing, method), to_json_bytes(document), method)


def verify_jose(
    token, candidates: list[VerificationMethod], kind: str
) -> VerificationResult:
    """Verify a credential or presentation secured with JOSE.

    Spec: 5.1 Verifying a Credential or Presentation Secured with JOSE
    https://www.w3.org/TR/vc-jose-cose/#alg-jose

    "A conforming JWS verifier implementation MUST use RFC7515 to verify
    conforming JWS documents".
    """
    securing = media_types.SECURING[(media_types.JOSE, kind)]
    try:
        _, claims = verify_jws(token, securing, candidates)
    except SecuringError as error:
        return VerificationResult(False, errors=[str(error)])
    return validate(claims, securing, candidates)
