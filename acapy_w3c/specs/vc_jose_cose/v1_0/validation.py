"""Checks before securing, and validation after verification.

Spec: 5.4 Validation
https://www.w3.org/TR/vc-jose-cose/#validation-algorithm
"""

import json
from dataclasses import dataclass, field

from ...vc_data_model.v2_0.validation import (
    credential_problems,
    is_enveloped,
    presentation_problems,
)
from . import media_types
from .key_discovery import KeyDiscoveryError, check_iss
from .keys import VerificationMethod

# Registered claims of the JWT (RFC 7519 4.1) and cnf (RFC 7800 3.1): they
# secure the document and are not part of it
REGISTERED_CLAIMS = ("iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf")

ENVELOPED_CREDENTIAL = "EnvelopedVerifiableCredential"


class SecuringError(ValueError):
    """A document cannot be secured, or a secured one does not verify."""


@dataclass
class VerificationResult:
    """The result of verifying a secured credential or presentation."""

    verified: bool
    document: dict | None = None
    media_type: str | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def to_json_bytes(document: dict) -> bytes:
    """A document as compact UTF-8 JSON, the payload of every mechanism."""
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_json_object(payload: bytes) -> dict:
    """A payload as a JSON object."""
    try:
        claims = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise SecuringError(f"the payload is not UTF-8 JSON: {error}") from error
    if not isinstance(claims, dict):
        raise SecuringError("the payload is not a JSON object")
    return claims


def check_no_vc_vp_claims(claims: dict) -> None:
    """3.1.3: "The JWT Claim Names vc and vp MUST NOT be present."."""
    present = [name for name in ("vc", "vp") if name in claims]
    if present:
        raise SecuringError(f"the {' and '.join(present)} claims MUST NOT be present")


def document_problems(document: dict, kind: str) -> list[str]:
    """The VC Data Model 2.0 conformance problems of a document.

    5.4: "All claims expected for the typ MUST be present", and "The verified
    document returned from verification MUST be a well-formed compact
    JSON-LD document" (checked by expanding it in JSON-LD safe mode).
    """
    if kind == media_types.CREDENTIAL:
        problems = credential_problems(document)
    else:
        problems = presentation_problems(document)
        # 3.1.2, 3.2.2, 3.3.2: "Verifiable Credentials secured in verifiable
        # presentations MUST use the Enveloped Verifiable Credential type"
        items = document.get("verifiableCredential", [])
        for index, item in enumerate(items if isinstance(items, list) else [items]):
            if not is_enveloped(item, ENVELOPED_CREDENTIAL):
                problems.append(
                    {
                        "detail": f"verifiableCredential[{index}] is not an "
                        f"{ENVELOPED_CREDENTIAL}"
                    }
                )
    return [p["detail"] for p in problems]


def check_securable(document, kind: str) -> None:
    """Check a document before securing it; raise SecuringError if it cannot be."""
    if not isinstance(document, dict):
        raise SecuringError("the document is not a JSON object")
    check_no_vc_vp_claims(document)
    problems = document_problems(document, kind)
    if problems:
        raise SecuringError("the document does not conform: " + "; ".join(problems))


def validate(
    claims: dict,
    securing: media_types.Securing,
    candidates: list[VerificationMethod],
) -> VerificationResult:
    """Validate a verified credential or presentation.

    Spec: 5.4 Validation
    https://www.w3.org/TR/vc-jose-cose/#validation-algorithm

    "All claims that are not understood MUST be ignored": the registered JWT
    claims are removed from the document. The credentials of a presentation
    are checked as secured credentials (see ``envelope``).
    """
    errors: list[str] = []
    warnings: list[str] = []
    try:
        check_no_vc_vp_claims(claims)
    except SecuringError as error:
        return VerificationResult(False, errors=[str(error)])
    document = {k: v for k, v in claims.items() if k not in REGISTERED_CLAIMS}
    if securing.kind == media_types.CREDENTIAL:
        try:
            check_iss(claims.get("iss"), document)
        except KeyDiscoveryError as error:
            errors.append(str(error))
    errors += document_problems(document, securing.kind)
    if securing.kind == media_types.PRESENTATION and not errors:
        # Imported here: envelope verifies credentials with every mechanism
        from .envelope import check_enveloped_credentials

        inner_errors, inner_warnings = check_enveloped_credentials(document, candidates)
        errors += inner_errors
        warnings += inner_warnings
    return VerificationResult(
        not errors,
        document if not errors else None,
        securing.media_type,
        errors,
        warnings,
    )
