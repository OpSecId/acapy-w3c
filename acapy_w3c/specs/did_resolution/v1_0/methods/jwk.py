"""Driver for the did:jwk method.

Method spec: did:jwk, https://github.com/quartzjer/did-jwk/blob/main/spec.md

Reading a did:jwk DID decodes its method specific identifier, the base64url
encoding of a JSON Web Key (RFC 7517), and expands the key to a DID document
with one ``JsonWebKey2020`` verification method, ``#0`` (section "Read" and
"To create the DID Document").
"""

import base64
import json
import re

from .. import models
from ..models import DidDocumentMetadata, ResolutionOptions, ResolutionResult
from . import MethodError

METHOD = "jwk"

# As for did:key: a did:jwk DID has a single version of its DID document
# (the method has no Update or Deactivate), so versionTime selects that
# document for any time. versionId has no meaning for did:jwk.
SUPPORTED_OPTIONS = {"accept", "versionTime"}

PREFIX = "did:jwk:"

CONTEXT = [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/suites/jws-2020/v1",
]

# The spec's base64url-value rule
BASE64URL_PATTERN = re.compile(r"[A-Za-z0-9_-]+")

# JWK members that hold private or secret key material: "d" (EC and OKP
# private key, RFC 7518 6.2.2.1 and RFC 8037 2), the RSA private members
# (RFC 7518 6.3.2), "k" (the oct symmetric key, RFC 7518 6.4.1) and "priv"
# (the AKP private key of the JOSE ML-DSA draft,
# draft-ietf-cose-dilithium). Security: "a JWK for a private key must never
# be used and must be rejected by all implementations when encountered".
PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv")

SIGNATURE_RELATIONSHIPS = (
    "assertionMethod",
    "authentication",
    "capabilityInvocation",
    "capabilityDelegation",
)


async def resolve(
    did: str, resolution_options: ResolutionOptions, *, profile=None
) -> ResolutionResult:
    """Read a did:jwk DID: expand it to its DID document.

    did:jwk DIDs are not stored in a registry, so they are never not found
    and never deactivated, and their documents carry no metadata.
    """
    return ResolutionResult(
        did_document=create_document(did),
        did_document_metadata=DidDocumentMetadata(),
    )


def create_document(did: str) -> dict:
    """Expand a did:jwk DID to its DID document.

    Spec: Read, steps 1-5, and "To create the DID Document"
    """
    jwk = decode_jwk(did)
    vm_id = f"{did}#0"
    document = {
        "@context": list(CONTEXT),
        "id": did,
        "verificationMethod": [
            {
                "id": vm_id,
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": jwk,
            }
        ],
    }
    # "If the JWK contains a use property with the value "sig" then the
    # keyAgreement property is not included in the DID Document. If the use
    # value is "enc" then only the keyAgreement property is included."
    # Without use, or with another value, the document has all five.
    use = jwk.get("use")
    if use != "enc":
        for relationship in SIGNATURE_RELATIONSHIPS:
            document[relationship] = [vm_id]
    if use != "sig":
        document["keyAgreement"] = [vm_id]
    return document


def decode_jwk(did: str) -> dict:
    """Decode and validate the JWK of a did:jwk DID.

    Spec: Read, steps 1-4
    """
    # 1. Remove the prefix did:jwk:
    if not did.startswith(PREFIX):
        raise invalid_did(f"{did} is not a did:jwk DID")
    value = did[len(PREFIX) :]
    # 2. Decode the remaining string using base64url
    raw = base64url_decode(value)
    # 3. Parse the decoded string as UTF-8 JSON
    try:
        jwk = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise invalid_did(f"the decoded value is not UTF-8 JSON: {error}") from error
    # 4. Validate the JWK properties
    if not isinstance(jwk, dict):
        raise invalid_did("the decoded value is not a JSON object (JWK)")
    kty = jwk.get("kty")
    if not isinstance(kty, str) or not kty:
        # RFC 7517 4.1: "kty" MUST be present in a JWK
        raise invalid_did('the JWK has no "kty" member')
    private = [name for name in PRIVATE_MEMBERS if name in jwk]
    if private:
        raise invalid_did("the JWK contains private key material: " + ", ".join(private))
    return jwk


def base64url_decode(value: str) -> bytes:
    """Decode unpadded base64url, accepting only its canonical encoding.

    As for did:key's ``u`` values: padding, other characters and non-zero
    trailing bits are invalid.
    """
    if not BASE64URL_PATTERN.fullmatch(value) or len(value) % 4 == 1:
        raise invalid_did("the method specific identifier is not base64url")
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode() != value:
        raise invalid_did("the method specific identifier is not canonical base64url")
    return decoded


def invalid_did(detail: str) -> MethodError:
    """An invalid did:jwk DID, as INVALID_DID."""
    return MethodError(models.INVALID_DID, detail)
