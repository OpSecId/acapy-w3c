"""Securing and verifying with SD-JWT.

Spec: 3.2 With SD-JWT and 5.2 Verifying a Credential or Presentation
Secured with SD-JWT
https://www.w3.org/TR/vc-jose-cose/#with-sd-jwt

SD-JWT is RFC 9901 (Selective Disclosure for JWTs). "Implementations MUST
support the compact serialization (application/sd-jwt)": the issuer-signed
JWT, then each Disclosure, each followed by "~". Key Binding JWTs are not
supported. Disclosures are hashed with SHA-256 (``_sd_alg`` "sha-256").
"""

import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass

from . import media_types
from .jose import (
    b64url,
    b64url_decode,
    decode_jws,
    encode_jws,
    protected_header,
    verify_jws,
)
from .keys import VerificationMethod
from .validation import (
    SecuringError,
    VerificationResult,
    check_securable,
    to_json_bytes,
    validate,
)

SD_ALG = "sha-256"
# 3.2.1, 3.2.2: implementers "SHOULD ensure that" these "are NOT selectively
# disclosable"; this implementation refuses to make them so
NOT_DISCLOSABLE = (
    "@context",
    "type",
    "credentialStatus",
    "credentialSchema",
    "relatedResource",
)
PATH_SEGMENT = re.compile(r"([^.\[\]]+)((?:\[\d+\])*)")


@dataclass
class SdJwt:
    """An SD-JWT in compact serialization, split into its parts."""

    jwt: str
    disclosures: list[str]

    @property
    def kid(self):
        """The kid of the issuer-signed JWT."""
        return decode_jws(self.jwt).kid


def split(token) -> SdJwt:
    """Split an SD-JWT: <JWT>~<Disclosure 1>~...~<Disclosure N>~ (RFC 9901 4)."""
    if not isinstance(token, str):
        raise SecuringError("an SD-JWT is a string")
    parts = token.strip().split("~")
    if len(parts) < 2:
        raise SecuringError("not an SD-JWT: no ~ separator")
    if parts[-1]:
        raise SecuringError("Key Binding JWTs are not supported")
    decode_jws(parts[0])
    disclosures = parts[1:-1]
    if any(not d for d in disclosures):
        raise SecuringError("an SD-JWT Disclosure is empty")
    return SdJwt(parts[0], disclosures)


def digest(disclosure: str) -> str:
    """The digest of a Disclosure: base64url(SHA-256(its ASCII bytes))."""
    return b64url(hashlib.sha256(disclosure.encode("ascii")).digest())


def parse_path(path) -> list:
    """A disclosure path, such as credentialSubject.phoneNumbers[0], as keys and indexes.

    A JSON Pointer (starting with "/") is also accepted.
    """
    if not isinstance(path, str) or not path:
        raise SecuringError(f"{path!r} is not a disclosure path")
    if path.startswith("/"):
        segments = []
        for part in path.split("/")[1:]:
            part = part.replace("~1", "/").replace("~0", "~")
            segments.append(int(part) if part.isdigit() else part)
        return segments
    segments: list = []
    for part in path.split("."):
        match = PATH_SEGMENT.fullmatch(part)
        if match is None:
            raise SecuringError(f"{path!r} is not a disclosure path")
        segments.append(match[1])
        segments += [int(i) for i in re.findall(r"\[(\d+)\]", match[2])]
    return segments


def make_disclosable(payload: dict, path: list) -> str:
    """Replace the value at path with a digest; return its Disclosure (RFC 9901 4.2)."""
    if isinstance(path[0], str) and path[0] in NOT_DISCLOSABLE:
        raise SecuringError(f"{path[0]} is not made selectively disclosable")
    parent = payload
    for segment in path[:-1]:
        parent = _child(parent, segment, path)
    last = path[-1]
    salt = b64url(os.urandom(16))
    if isinstance(parent, dict) and isinstance(last, str):
        if last not in parent or last in ("_sd", "..."):
            raise SecuringError(f"{_show(path)} is not in the document")
        disclosure = b64url(to_json_bytes([salt, last, parent.pop(last)]))
        parent.setdefault("_sd", []).append(digest(disclosure))
        parent["_sd"].sort()
    elif isinstance(parent, list) and isinstance(last, int):
        if last >= len(parent):
            raise SecuringError(f"{_show(path)} is not in the document")
        disclosure = b64url(to_json_bytes([salt, parent[last]]))
        parent[last] = {"...": digest(disclosure)}
    else:
        raise SecuringError(f"{_show(path)} is not in the document")
    return disclosure


def _child(parent, segment, path):
    if isinstance(parent, dict) and isinstance(segment, str) and segment in parent:
        return parent[segment]
    if isinstance(parent, list) and isinstance(segment, int) and segment < len(parent):
        return parent[segment]
    raise SecuringError(f"{_show(path)} is not in the document")


def _show(path: list) -> str:
    return "".join(f"[{s}]" if isinstance(s, int) else f".{s}" for s in path).lstrip(".")


def secure_with_sd_jwt(
    document: dict, method: VerificationMethod, kind: str, disclosure_paths=()
) -> str:
    """Secure a credential or presentation as an SD-JWT.

    ``disclosure_paths`` name the claims to make selectively disclosable;
    deeper paths are processed first, so a disclosable claim may hold
    disclosable claims.

    Spec: 3.2.1 Securing JSON-LD Verifiable Credentials with SD-JWT and 3.2.2
    Securing JSON-LD Verifiable Presentations with SD-JWT
    https://www.w3.org/TR/vc-jose-cose/#securing-with-sd-jwt

    "A conforming SD-JWT issuer implementation MUST use SD-JWT to secure this
    media type."
    """
    securing = media_types.SECURING[(media_types.SD_JWT, kind)]
    check_securable(document, kind)
    payload = copy.deepcopy(document)
    paths = [parse_path(p) for p in disclosure_paths or ()]
    disclosures = [
        make_disclosable(payload, path) for path in sorted(paths, key=len, reverse=True)
    ]
    payload["_sd_alg"] = SD_ALG
    jwt = encode_jws(protected_header(securing, method), to_json_bytes(payload), method)
    return "~".join([jwt, *disclosures]) + "~"


def decode_disclosure(disclosure: str) -> list:
    """A Disclosure as [salt, name, value] or [salt, value] (RFC 9901 4.2)."""
    try:
        value = json.loads(b64url_decode(disclosure).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise SecuringError(f"a Disclosure is not base64url JSON: {error}") from error
    if (
        not isinstance(value, list)
        or len(value) not in (2, 3)
        or not isinstance(value[0], str)
    ):
        raise SecuringError("a Disclosure is not an array of a salt and a claim")
    if len(value) == 3 and (not isinstance(value[1], str) or value[1] in ("_sd", "...")):
        raise SecuringError("a Disclosure has an invalid claim name")
    return value


class Disclosed:
    """The Disclosures of an SD-JWT, by digest, put back as they are referenced.

    Every digest names at most one claim, and every Disclosure must be named
    by a digest in the payload or in another disclosed claim.
    """

    def __init__(self, disclosures: list[str]):
        """Decode the Disclosures; a repeated one is refused."""
        self.by_digest: dict[str, list] = {}
        self.used: set[str] = set()
        for disclosure in disclosures:
            key = digest(disclosure)
            if key in self.by_digest:
                raise SecuringError("a Disclosure appears twice")
            self.by_digest[key] = decode_disclosure(disclosure)

    def take(self, key, size: int):
        """The Disclosure a digest names, or None; it has ``size`` items."""
        if not isinstance(key, str):
            raise SecuringError("a digest is not a string")
        if key in self.used:
            raise SecuringError("a digest appears twice")
        self.used.add(key)
        found = self.by_digest.get(key)
        if found is not None and len(found) != size:
            raise SecuringError(
                "an array element Disclosure has a claim name"
                if size == 2
                else "an object property Disclosure has no claim name"
            )
        return found

    def walk(self, value):
        """A value with its disclosed claims put back."""
        if isinstance(value, list):
            return self.walk_array(value)
        if isinstance(value, dict):
            return self.walk_object(value)
        return value

    def walk_array(self, value: list) -> list:
        """Array elements: {"...": digest} is replaced or, if withheld, dropped."""
        out = []
        for item in value:
            if isinstance(item, dict) and set(item) == {"..."}:
                found = self.take(item["..."], 2)
                if found is not None:
                    out.append(self.walk(found[1]))
            else:
                out.append(self.walk(item))
        return out

    def walk_object(self, value: dict) -> dict:
        """Object properties: each _sd digest adds its disclosed claim."""
        out = {name: self.walk(item) for name, item in value.items() if name != "_sd"}
        digests = value.get("_sd", [])
        if not isinstance(digests, list):
            raise SecuringError("_sd is not an array")
        for key in digests:
            found = self.take(key, 3)
            if found is None:
                continue
            if found[1] in out:
                raise SecuringError(
                    f"the disclosed claim {found[1]!r} is already present"
                )
            out[found[1]] = self.walk(found[2])
        return out


def process(payload: dict, disclosures: list[str]) -> dict:
    """The payload with the disclosed claims put back (RFC 9901 7.1 step 3)."""
    disclosed = Disclosed(disclosures)
    result = disclosed.walk(payload)
    if set(disclosed.by_digest) - disclosed.used:
        raise SecuringError("a Disclosure is not referenced by the SD-JWT")
    return result


def verify_sd_jwt(
    token, candidates: list[VerificationMethod], kind: str
) -> VerificationResult:
    """Verify a credential or presentation secured with SD-JWT.

    Spec: 5.2 Verifying a Credential or Presentation Secured with SD-JWT
    https://www.w3.org/TR/vc-jose-cose/#alg-sd-jwt

    "A conforming SD-JWT verifier implementation MUST use SD-JWT to verify
    conforming JWS documents".
    """
    securing = media_types.SECURING[(media_types.SD_JWT, kind)]
    try:
        parts = split(token)
        _, claims = verify_jws(parts.jwt, securing, candidates)
        sd_alg = claims.pop("_sd_alg", SD_ALG)
        if sd_alg != SD_ALG:
            raise SecuringError(f"_sd_alg {sd_alg!r} is not supported")
        claims = process(claims, parts.disclosures)
    except SecuringError as error:
        return VerificationResult(False, errors=[str(error)])
    return validate(claims, securing, candidates)
