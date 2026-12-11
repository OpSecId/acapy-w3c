"""Verification methods with JSON Web Keys, and signing with them.

Spec: 4.2 Using Controlled Identifier Documents
https://www.w3.org/TR/vc-jose-cose/#using-controlled-identifier-documents

"The value of the type property of the verification method MUST be
JsonWebKey." "Verification material MUST be expressed in the publicKeyJwk
property of a JsonWebKey."

Keys are P-256, P-384 and P-521 (ES256, ES384, ES512) and Ed25519 (EdDSA).
ECDSA signatures are r || s (RFC 7518 3.4, RFC 9053 2.1).
"""

import json
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from jwcrypto import jwk
from jwcrypto.common import JWException

JSON_WEB_KEY = "JsonWebKey"

# JOSE algorithm -> (kty, crv, hash, size of r and of s)
ALGORITHMS = {
    "ES256": ("EC", "P-256", hashes.SHA256, 32),
    "ES384": ("EC", "P-384", hashes.SHA384, 48),
    "ES512": ("EC", "P-521", hashes.SHA512, 66),
    "EdDSA": ("OKP", "Ed25519", None, None),
}
# COSE algorithm identifiers (RFC 9053 2.1, 2.2)
COSE_ALGORITHMS = {-7: "ES256", -35: "ES384", -36: "ES512", -8: "EdDSA"}
COSE_IDS = {name: number for number, name in COSE_ALGORITHMS.items()}

# The thumbprint URI prefix of RFC 9278
THUMBPRINT_URI = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"


class KeyError_(ValueError):
    """A key or verification method that cannot be used."""


@dataclass
class VerificationMethod:
    """A JsonWebKey verification method, with its private key if known."""

    id: str
    controller: str | None
    public_jwk: dict
    private_jwk: dict | None = None
    _key: jwk.JWK | None = field(default=None, repr=False)

    @property
    def algorithm(self) -> str:
        """The JOSE algorithm of the key."""
        return algorithm_of(self.public_jwk)

    @property
    def jwk(self) -> jwk.JWK:
        """The key as a jwcrypto JWK (private if known)."""
        if self._key is None:
            self._key = jwk.JWK(**(self.private_jwk or self.public_jwk))
        return self._key

    def key_ids(self) -> set[str]:
        """The values a kid may take to name this key.

        The verification method id (4.1.1: kid is the DID URL when the key
        is a DID URL; 4.2: an absolute URL to a verification method), the
        JWK's own kid, and its JWK thumbprint, bare or as a thumbprint URI
        (4.2: "RECOMMENDED to be an absolute URL that includes a JWK
        Thumbprint URI").
        """
        thumbprint = jwk.JWK(**self.public_jwk).thumbprint()
        ids = {self.id, thumbprint, THUMBPRINT_URI + thumbprint}
        if isinstance(self.public_jwk.get("kid"), str):
            ids.add(self.public_jwk["kid"])
        return ids


def algorithm_of(public_jwk: dict) -> str:
    """The JOSE algorithm for a public JWK's key type and curve."""
    for name, (kty, crv, _, _) in ALGORITHMS.items():
        if public_jwk.get("kty") == kty and public_jwk.get("crv") == crv:
            return name
    raise KeyError_(
        f"unsupported key: kty {public_jwk.get('kty')!r}, crv {public_jwk.get('crv')!r}"
    )


def load_verification_method(data: dict) -> VerificationMethod:
    """A verification method from its JSON, with ``secretKeyJwk`` if present.

    The test suites give the private key as ``secretKeyJwk`` (or
    ``privateKeyJwk``) next to ``publicKeyJwk``.
    """
    if not isinstance(data, dict):
        raise KeyError_("a verification method is a JSON object")
    # 4.2: "The value of the type property ... MUST be JsonWebKey"
    if data.get("type") != JSON_WEB_KEY:
        raise KeyError_(
            f"verification method type {data.get('type')!r} is not JsonWebKey"
        )
    # 4.2: "Verification material MUST be expressed in the publicKeyJwk property"
    public_jwk = data.get("publicKeyJwk")
    if not isinstance(public_jwk, dict) or "d" in public_jwk:
        raise KeyError_("publicKeyJwk is missing, or is a private key")
    if not isinstance(data.get("id"), str):
        raise KeyError_("the verification method has no id")
    private_jwk = data.get("secretKeyJwk") or data.get("privateKeyJwk")
    method = VerificationMethod(
        data["id"], data.get("controller"), public_jwk, private_jwk
    )
    algorithm_of(public_jwk)
    try:
        method.jwk  # noqa: B018 (parses the key)
    except (JWException, ValueError, TypeError) as error:
        raise KeyError_(f"the key does not parse: {error}") from error
    return method


def sign(method: VerificationMethod, algorithm: str, data: bytes) -> bytes:
    """Sign data with the method's private key (JWS and COSE signature)."""
    if method.private_jwk is None:
        raise KeyError_("no private key for the verification method")
    if algorithm != method.algorithm:
        raise KeyError_(f"{algorithm} is not the key's algorithm, {method.algorithm}")
    key = method.jwk.get_op_key("sign")
    _, _, digest, size = ALGORITHMS[algorithm]
    if algorithm == "EdDSA":
        return key.sign(data)
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(digest())))
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def verify(
    method: VerificationMethod, algorithm: str, data: bytes, signature: bytes
) -> bool:
    """Verify a signature with the method's public key.

    The algorithm must be the key's own, so a header cannot pick another.
    """
    if algorithm != method.algorithm:
        return False
    key = jwk.JWK(**method.public_jwk).get_op_key("verify")
    _, _, digest, size = ALGORITHMS[algorithm]
    try:
        if algorithm == "EdDSA":
            if not isinstance(key, ed25519.Ed25519PublicKey):
                return False
            key.verify(signature, data)
            return True
        if len(signature) != 2 * size:
            return False
        r = int.from_bytes(signature[:size], "big")
        s = int.from_bytes(signature[size:], "big")
        key.verify(encode_dss_signature(r, s), data, ec.ECDSA(digest()))
        return True
    except InvalidSignature:
        return False


def read_verification_method(path: str) -> VerificationMethod:
    """A verification method from a JSON file."""
    with open(path, encoding="utf-8") as file:
        return load_verification_method(json.load(file))
