"""Securing and verifying with COSE.

Spec: 3.3 With COSE and 5.3 Verifying a Credential or Presentation Secured
with COSE
https://www.w3.org/TR/vc-jose-cose/#securing-with-cose

COSE_Sign1 (RFC 9052 4.2), tagged 18, with the credential or presentation
as JSON in the payload. The protected header has alg (1), content type (3),
kid (4) and typ (16, RFC 9596).
"""

import base64
import re
from collections.abc import Mapping
from dataclasses import dataclass

import cbor2

from . import media_types
from .key_discovery import KeyDiscoveryError, discover_key
from .keys import COSE_ALGORITHMS, COSE_IDS, VerificationMethod, sign, verify
from .validation import (
    SecuringError,
    VerificationResult,
    check_securable,
    parse_json_object,
    to_json_bytes,
    validate,
)

COSE_SIGN1_TAG = 18
# Header labels (RFC 9052 3.1; typ: RFC 9596 2)
ALG, CRIT, CONTENT_TYPE, KID, TYP = 1, 2, 3, 4, 16

BASE64 = re.compile(r"[A-Za-z0-9+/_-]*={0,2}")


@dataclass
class Sign1:
    """A decoded COSE_Sign1 message."""

    protected_bytes: bytes
    protected: dict
    unprotected: dict
    payload: bytes
    signature: bytes

    def header(self, label):
        """A header parameter, protected first."""
        if label in self.protected:
            return self.protected[label]
        return self.unprotected.get(label)

    @property
    def kid(self):
        """The kid header parameter."""
        return self.header(KID)


def decode_base64(text: str) -> bytes:
    """Base64 (standard or URL-safe, padded or not) to bytes."""
    text = "".join(text.split()) if isinstance(text, str) else ""
    if not text or not BASE64.fullmatch(text) or len(text.rstrip("=")) % 4 == 1:
        raise SecuringError("not base64")
    text = text.rstrip("=").replace("-", "+").replace("_", "/")
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def sig_structure(protected_bytes: bytes, payload: bytes) -> bytes:
    """The Sig_structure to sign (RFC 9052 4.4), with no external AAD."""
    return cbor2.dumps(["Signature1", protected_bytes, b"", payload])


def _load(data: bytes, what: str):
    try:
        return cbor2.loads(data)
    except (cbor2.CBORDecodeError, ValueError) as error:
        raise SecuringError(f"{what} is not CBOR: {error}") from error


def decode_sign1(message) -> Sign1:
    """Decode a COSE_Sign1 message, tagged 18 or untagged, without verifying it."""
    if not isinstance(message, bytes):
        raise SecuringError("a COSE message is bytes")
    value = _load(message, "the message")
    if isinstance(value, cbor2.CBORTag):
        if value.tag != COSE_SIGN1_TAG:
            raise SecuringError(f"CBOR tag {value.tag} is not COSE_Sign1 (18)")
        value = value.value
    # cbor2 may decode arrays as tuples
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        raise SecuringError("not a COSE_Sign1 array of four items")
    protected_bytes, unprotected, payload, signature = value
    if not isinstance(protected_bytes, bytes) or not isinstance(unprotected, Mapping):
        raise SecuringError("the COSE_Sign1 headers are malformed")
    if not isinstance(payload, bytes):
        raise SecuringError(
            "the COSE_Sign1 payload is missing (detached payloads are not supported)"
        )
    if not isinstance(signature, bytes):
        raise SecuringError("the COSE_Sign1 signature is not bytes")
    protected = _load(protected_bytes, "the protected header") if protected_bytes else {}
    if not isinstance(protected, Mapping):
        raise SecuringError("the protected header is not a map")
    return Sign1(protected_bytes, dict(protected), dict(unprotected), payload, signature)


def check_header(message: Sign1, securing: media_types.Securing) -> str:
    """Check the COSE header parameters; return the JOSE name of alg.

    alg must be protected; crit names extensions this implementation does
    not understand, so any is refused (RFC 9052 3.1); typ (16) and content
    type (3), when present, must be the media types 3.3.1 and 3.3.2 name.
    """
    algorithm = COSE_ALGORITHMS.get(message.protected.get(ALG))
    if algorithm is None:
        raise SecuringError(
            f"alg {message.protected.get(ALG)!r} is not a supported protected alg"
        )
    if message.header(CRIT) is not None:
        raise SecuringError("crit names extensions not understood")
    typ = message.header(TYP)
    if typ is not None and not media_types.same_media_type(typ, securing.media_type):
        raise SecuringError(f"typ {typ!r} is not {securing.media_type}")
    content_type = message.header(CONTENT_TYPE)
    if content_type is not None and not media_types.same_media_type(
        content_type, securing.content_type
    ):
        raise SecuringError(
            f"content type {content_type!r} is not {securing.content_type}"
        )
    return algorithm


def secure_with_cose(document: dict, method: VerificationMethod, kind: str) -> bytes:
    """Secure a credential or presentation as a COSE_Sign1 message.

    Spec: 3.3.1 Securing JSON-LD Verifiable Credentials with COSE and 3.3.2
    Securing JSON-LD Verifiable Presentations with COSE
    https://www.w3.org/TR/vc-jose-cose/#securing-vcs-with-cose

    "A conforming COSE issuer implementation MUST use COSE_Sign1 as
    specified in RFC9052 to secure this media type." typ (16) "SHOULD be"
    application/vc+cose (or vp+cose) and content type (3) application/vc (or
    vp). kid is the verification method id, as for JOSE.
    """
    securing = media_types.SECURING[(media_types.COSE, kind)]
    check_securable(document, kind)
    protected_bytes = cbor2.dumps(
        {
            ALG: COSE_IDS[method.algorithm],
            CONTENT_TYPE: securing.content_type,
            KID: method.id.encode("utf-8"),
            TYP: securing.media_type,
        }
    )
    payload = to_json_bytes(document)
    signature = sign(method, method.algorithm, sig_structure(protected_bytes, payload))
    return cbor2.dumps(
        cbor2.CBORTag(COSE_SIGN1_TAG, [protected_bytes, {}, payload, signature])
    )


def verify_cose(
    message, candidates: list[VerificationMethod], kind: str
) -> VerificationResult:
    """Verify a credential or presentation secured with COSE.

    Spec: 5.3 Verifying a Credential or Presentation Secured with COSE
    https://www.w3.org/TR/vc-jose-cose/#alg-cose

    "A conforming COSE verifier implementation MUST use COSE_Sign1 as
    specified in RFC9052 to verify" (RFC 9052 4.4). ``message`` is the
    COSE_Sign1 bytes, or base64 text of them.
    """
    securing = media_types.SECURING[(media_types.COSE, kind)]
    try:
        if isinstance(message, str):
            message = decode_base64(message)
        sign1 = decode_sign1(message)
        algorithm = check_header(sign1, securing)
        try:
            method = discover_key(sign1.kid, candidates)
        except KeyDiscoveryError as error:
            raise SecuringError(str(error)) from error
        data = sig_structure(sign1.protected_bytes, sign1.payload)
        if not verify(method, algorithm, data, sign1.signature):
            raise SecuringError("the COSE_Sign1 signature does not verify")
        claims = parse_json_object(sign1.payload)
    except SecuringError as error:
        return VerificationResult(False, errors=[str(error)])
    return validate(claims, securing, candidates)
