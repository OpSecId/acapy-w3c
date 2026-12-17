"""Retrieve a verification method and its public key.

Spec: Controlled Identifiers v1.0, 3.3 Retrieve Verification Method
https://www.w3.org/TR/cid-1.0/#retrieve-verification-method

Controller documents are dereferenced with this plugin's DID resolver, so
verification methods can be DID URLs of the methods it resolves (did:key,
did:jwk, did:web, did:webvh). Other URL schemes are not dereferenced.
"""

import base64
import json
from dataclasses import dataclass
from urllib.parse import urldefrag

import base58
from aries_askar import AskarError, Key

from . import multikey
from .problems import (
    INVALID_CONTROLLED_IDENTIFIER_DOCUMENT,
    INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID,
    INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD,
    INVALID_VERIFICATION_METHOD,
    INVALID_VERIFICATION_METHOD_URL,
    ProblemError,
)

# Verification relationships (Controlled Identifiers v1.0, 2.3)
RELATIONSHIPS = {
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
}


@dataclass(frozen=True)
class PublicKey:
    """A public key from a verification method."""

    algorithm: str  # "Ed25519", "P-256" or "P-384"
    raw: bytes
    verification_method: dict
    controller_document: dict


async def retrieve_verification_method(
    vm_identifier, verification_relationship: str, *, profile=None
) -> tuple[dict, dict]:
    """Retrieve a verification method for a verification relationship.

    Returns the verification method and its controller document; raises
    ``ProblemError`` with the error type the algorithm names.
    """
    # 1: vmIdentifier is a valid URL
    if not isinstance(vm_identifier, str) or ":" not in vm_identifier:
        raise ProblemError(
            INVALID_VERIFICATION_METHOD_URL,
            f"verification method {vm_identifier!r} is not a URL",
        )
    # 2, 3: the controller document URL and the fragment
    controller_document_url, vm_fragment = urldefrag(vm_identifier)
    # 4: dereference the controller document
    controller_document = await dereference(controller_document_url, profile)
    # 5: the controller document conforms
    if not isinstance(controller_document, dict) or not isinstance(
        controller_document.get("id"), str
    ):
        raise ProblemError(
            INVALID_CONTROLLED_IDENTIFIER_DOCUMENT,
            f"{controller_document_url} did not dereference to a controlled "
            "identifier document",
        )
    # 6: its id is the controller document URL
    if controller_document["id"] != controller_document_url:
        raise ProblemError(
            INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID,
            f"controlled identifier document id {controller_document['id']!r} "
            f"does not match {controller_document_url!r}",
        )
    # 7: dereference the fragment
    verification_method = find_verification_method(controller_document, vm_identifier)
    # 8: a conforming verification method
    if (
        not isinstance(verification_method, dict)
        or not isinstance(verification_method.get("type"), str)
        or not isinstance(verification_method.get("controller"), str)
    ):
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            f"no conforming verification method {vm_identifier!r}",
        )
    # 9: its id is vmIdentifier
    if absolute(verification_method["id"], controller_document_url) != vm_identifier:
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            f"verification method id does not match {vm_identifier!r}",
        )
    # 10: its controller is the controller document URL
    if (
        absolute(verification_method["controller"], controller_document_url)
        != controller_document_url
    ):
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            f"verification method controller {verification_method['controller']!r} "
            f"is not {controller_document_url!r}",
        )
    # 11: associated with the verification relationship
    if not associated(controller_document, verification_relationship, vm_identifier):
        raise ProblemError(
            INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD,
            f"{vm_identifier} is not in {verification_relationship!r} "
            "of its controller document",
        )
    # 12
    return verification_method, controller_document


async def dereference(url: str, profile=None) -> dict | None:
    """Dereference a controller document URL (a DID) with the DID resolver."""
    # Imported here: the resolver imports this package's modules
    from ..specs.did_resolution.v1_0.models import ResolutionOptions
    from ..specs.did_resolution.v1_0.resolver import resolve

    if not url.startswith("did:"):
        return None
    result = await resolve(url, ResolutionOptions(), profile=profile)
    return result.did_document


def absolute(url: str, base: str) -> str:
    """The absolute URL of a value that may be a relative fragment reference."""
    if isinstance(url, str) and url.startswith("#"):
        return base + url
    return url


def find_verification_method(document: dict, vm_identifier: str) -> dict | None:
    """Find a verification method by id, listed or embedded in a relationship."""
    base = document["id"]
    candidates = list(document.get("verificationMethod") or [])
    for name in RELATIONSHIPS:
        candidates += [m for m in document.get(name) or [] if isinstance(m, dict)]
    for method in candidates:
        if isinstance(method, dict) and absolute(method.get("id"), base) == vm_identifier:
            return method
    return None


def associated(document: dict, relationship: str, vm_identifier: str) -> bool:
    """Whether the verification relationship lists the method, by URL or value."""
    base = document["id"]
    entries = document.get(relationship)
    if not isinstance(entries, list):
        return False
    for entry in entries:
        value = entry.get("id") if isinstance(entry, dict) else entry
        if isinstance(value, str) and absolute(value, base) == vm_identifier:
            return True
    return False


async def retrieve_public_key(
    vm_identifier,
    verification_relationship: str,
    *,
    profile=None,
    key_types: tuple[str, ...] = (multikey.ED25519,),
) -> PublicKey:
    """Retrieve a verification method and decode its public key.

    The key must be one of ``key_types`` (Ed25519 unless the caller names
    others); any other key raises INVALID_VERIFICATION_METHOD.
    """
    method, document = await retrieve_verification_method(
        vm_identifier, verification_relationship, profile=profile
    )
    key_type, raw = public_key(method)
    if key_type not in key_types:
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            f"verification method {method.get('id')!r} has a {key_type} key, "
            f"not {' or '.join(key_types)}",
        )
    return PublicKey(key_type, raw, method, document)


def public_key(method: dict) -> tuple[str, bytes]:
    """The key type and raw public key of a verification method.

    Multikey (Ed25519, and P-256 and P-384 as compressed points),
    Ed25519VerificationKey2018/2020 and JWK (OKP Ed25519, EC P-256 and
    P-384) are supported. ECDSA keys are returned compressed.
    """
    multibase = method.get("publicKeyMultibase")
    if isinstance(multibase, str):
        if not multibase.startswith("z"):
            raise ProblemError(
                INVALID_VERIFICATION_METHOD,
                "publicKeyMultibase is not base58-btc multibase",
            )
        try:
            decoded = base58.b58decode(multibase[1:])
        except ValueError as error:
            raise ProblemError(
                INVALID_VERIFICATION_METHOD, f"publicKeyMultibase: {error}"
            ) from error
        found = multikey.decode_multikey(decoded)
        if found is not None:
            return found
        if method.get("type") == "Ed25519VerificationKey2018" and len(decoded) == 32:
            return multikey.ED25519, decoded
        raise ProblemError(
            INVALID_VERIFICATION_METHOD,
            "publicKeyMultibase is not an Ed25519, P-256 or P-384 Multikey",
        )
    jwk = method.get("publicKeyJwk")
    if isinstance(jwk, dict):
        found = jwk_public_key(jwk)
        if found is not None:
            return found
    raise ProblemError(
        INVALID_VERIFICATION_METHOD,
        f"verification method {method.get('id')!r} has no supported public key",
    )


def jwk_public_key(jwk: dict) -> tuple[str, bytes] | None:
    """The key type and raw public key of a public JWK, or None."""
    if "d" in jwk:
        # a private key is never a verification method's public key
        return None
    kty, crv = jwk.get("kty"), jwk.get("crv")
    if kty == "OKP" and crv == "Ed25519":
        x = jwk.get("x")
        if isinstance(x, str):
            raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
            if len(raw) == 32:
                return multikey.ED25519, raw
        return None
    if kty == "EC" and crv in (multikey.P256, multikey.P384):
        try:
            key = Key.from_jwk(
                json.dumps({k: jwk.get(k) for k in ("kty", "crv", "x", "y")})
            )
        except AskarError:
            return None
        return crv, key.get_public_bytes()
    return None
