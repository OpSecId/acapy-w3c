"""The console's root controller: invoking the agent's root capabilities.

``ROOT_CONTROLLER_SEED`` is 32 characters whose bytes are the Ed25519 seed,
as ACA-Py's own ``--seed``. Its did:key is the agent's ``zcap.controller``:
it controls the root capability of each instance,
``urn:zcap:root:<encodeURIComponent(instance URL)>``, where the instance URL
is ``<public URL>/<issuers|verifiers|holders|statuses>/<id>``, or
``<public URL>/workflows`` for the workflow service.

A call to an instance path is signed as the ezcap tooling of the W3C test
suites signs it (draft-cavage-http-signatures-12): an ``Authorization:
Signature`` header over ``(key-id)``, ``(created)``, ``(expires)``,
``(request-target)``, ``host`` and ``capability-invocation``, plus
``content-type`` and ``digest`` with a body, and a ``Capability-Invocation``
header naming the root capability and the action (``read`` for GET,
``write`` otherwise).
"""

import base64
import hashlib
import re
import time
from urllib.parse import quote, urlsplit

import base58
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SEED_LENGTH = 32
ROOT_PREFIX = "urn:zcap:root:"
# Multicodec prefixes (varint): ed25519-pub 0xed, ed25519-priv 0x1300
ED25519_PUB = b"\xed\x01"
ED25519_PRIV = b"\x80\x26"
# Seconds a signature stays valid, as ezcap signs
SIGNATURE_LIFETIME = 600
INSTANCE = re.compile(r"/(issuers|verifiers|holders|statuses)/([^/?]+)")


def seed_bytes(seed: str) -> bytes:
    """The 32 bytes of a seed, or ValueError."""
    raw = seed.encode()
    if len(raw) != SEED_LENGTH:
        raise ValueError(f"ROOT_CONTROLLER_SEED must be {SEED_LENGTH} characters")
    return raw


def root_id(target: str) -> str:
    """The root capability id of a target (``encodeURIComponent``)."""
    return ROOT_PREFIX + quote(target, safe="-_.!~*'()")


def instance_url(public_url: str, path: str) -> str | None:
    """The URL of the instance a path belongs to, or None."""
    match = INSTANCE.match(path)
    if match:
        kind, name = match.groups()
        return f"{public_url}/{kind}/{name}"
    if path == "/workflows" or path.startswith(("/workflows/", "/workflows?")):
        return f"{public_url}/workflows"
    return None


class RootController:
    """The console's root controller key."""

    def __init__(self, seed: str):
        """Derive the key and its did:key from the seed."""
        self._seed = seed_bytes(seed)
        self._key = Ed25519PrivateKey.from_private_bytes(self._seed)
        public = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_key_multibase = "z" + base58.b58encode(ED25519_PUB + public).decode()
        self.did = "did:key:" + self.public_key_multibase
        self.key_id = f"{self.did}#{self.public_key_multibase}"

    def __repr__(self) -> str:
        """Name the DID only, never the key."""
        return f"RootController({self.did})"

    @property
    def secret_key_multibase(self) -> str:
        """The Multikey secret key (z3u2...): the seed, ed25519-priv prefixed."""
        return "z" + base58.b58encode(ED25519_PRIV + self._seed).decode()

    def headers(
        self,
        method: str,
        url: str,
        public_url: str,
        body: bytes | None = None,
        content_type: str | None = None,
        now: float | None = None,
    ) -> dict:
        """The invocation headers of a call, or {} if its path is no instance's."""
        parts = urlsplit(url)
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        target = instance_url(public_url, parts.path)
        if target is None:
            return {}
        created = int(time.time() if now is None else now)
        action = "read" if method.upper() == "GET" else "write"
        headers = {
            "host": urlsplit(public_url).netloc,
            "capability-invocation": (f'zcap id="{root_id(target)}",action="{action}"'),
        }
        if body is not None:
            digest = hashlib.sha256(body).digest()
            headers["content-type"] = content_type or "application/json"
            headers["digest"] = "mh=u" + base64.urlsafe_b64encode(
                b"\x12\x20" + digest
            ).decode().rstrip("=")
        pseudo = {
            "(key-id)": self.key_id,
            "(created)": str(created),
            "(expires)": str(created + SIGNATURE_LIFETIME),
            "(request-target)": f"{method.lower()} {path}",
        }
        names = list(pseudo) + list(headers)
        text = "\n".join(
            f"{name}: {pseudo[name] if name in pseudo else headers[name]}"
            for name in names
        )
        signature = base64.b64encode(self._key.sign(text.encode())).decode()
        headers["authorization"] = (
            f'Signature keyId="{self.key_id}",headers="{" ".join(names)}",'
            f'signature="{signature}",created="{created}",'
            f'expires="{created + SIGNATURE_LIFETIME}"'
        )
        return {name.title(): value for name, value in headers.items()}
