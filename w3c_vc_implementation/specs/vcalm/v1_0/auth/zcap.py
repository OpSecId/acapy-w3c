"""Authorization capabilities (ZCAPs) on the VCALM endpoints.

Spec: VCALM v1.0, 2.4 Authorization: "implementations are expected to
support" OAuth 2.0 and authorization capabilities. The capability data model
is Authorization Capabilities for Linked Data v0.3
(https://w3c-ccg.github.io/zcap-spec/), and a capability is invoked with an
HTTP request signed as in Signing HTTP Messages
(draft-cavage-http-signatures-12), with a ``Capability-Invocation`` header.
This follows the conventions of the ezcap tooling the W3C test suites use.

Each instance has a root capability, ``urn:zcap:root:<instance URL>``, whose
controller is the instance's ``controller`` or the configured default
(``zcap.controller``). The workflow service is one instance, at
``<public URL>/workflows``. A request is authorized when:

1. Its HTTP signature verifies, over ``(key-id)``, ``(created)``,
   ``(expires)``, ``(request-target)``, ``host`` and
   ``capability-invocation`` (and ``content-type`` and ``digest`` with a
   body), with the key's ``capabilityInvocation`` verification method; the
   signature is not expired, ``host`` is this server's and ``digest`` is the
   body's.
2. The invoked capability is the instance's root capability (by id), or a
   delegated capability (in the header) whose chain leads to it. Each
   delegation proof is an Ed25519Signature2020 ``capabilityDelegation`` proof
   by a controller of the parent; targets, actions and expiry narrow along
   the chain; the chain has at most 10 capabilities.
3. The request URL is the invoked capability's target or below it, the
   action (``read`` for GET, ``write`` otherwise) is allowed, and the signer
   is a controller of the invoked capability.
"""

import base64
import copy
import gzip
import hashlib
import json
import re
import time
from datetime import datetime
from urllib.parse import quote, urlsplit

import base58
from aiohttp import web
from aries_askar import AskarError, Key, KeyAlg

from .....common import jsonld, multikey
from .....common.problems import ProblemError
from .....common.verification_method import retrieve_verification_method
from ....vc_di_eddsa.v1_0.cryptosuites import ed25519_signature_2020
from .. import http, instances

ROOT_PREFIX = "urn:zcap:root:"
MAX_CHAIN_LENGTH = 10
# Seconds of clock skew allowed on signature and capability times
CLOCK_SKEW = 300
REQUIRED_HEADERS = (
    "(key-id)",
    "(created)",
    "(expires)",
    "(request-target)",
    "host",
    "capability-invocation",
)
INSTANCE = re.compile(r"/(issuers|verifiers|holders|statuses)/([^/]+)")
# The instance type of each path segment
PATH_TYPES = {
    "issuers": "issuer",
    "verifiers": "verifier",
    "holders": "holder",
    "statuses": "status",
    "workflows": "workflows",
}
PARAMETER = re.compile(r'\s*([A-Za-z-]+)="([^"]*)"\s*(?:,|$)')


class NotAuthorized(Exception):
    """The request is not authorized: ``status`` 401 or 403."""

    def __init__(self, status: int, detail: str):
        """Keep the status and the reason."""
        super().__init__(detail)
        self.status = status
        self.detail = detail


def settings(request: web.Request) -> dict:
    """The zcap configuration (empty when ZCAPs are not configured)."""
    return http.config(request).zcap or {}


def root_id(target: str) -> str:
    """The root capability id of a target (``encodeURIComponent``)."""
    return ROOT_PREFIX + quote(target, safe="-_.!~*'()")


def instance_url(public_url: str, path: str) -> tuple[str, str, str] | None:
    """The instance a path belongs to: (kind, id, URL), or None."""
    match = INSTANCE.match(path)
    if match:
        kind, name = match.groups()
        return kind, name, f"{public_url}/{kind}/{name}"
    if path == "/workflows" or path.startswith("/workflows/"):
        return "workflows", "", f"{public_url}/workflows"
    return None


async def controller_of(request: web.Request, kind: str, name: str) -> str | None:
    """The controller of an instance: its own, or the configured default."""
    kind = PATH_TYPES[kind]
    entry = await instances.find(http.store(request), kind, name or None)
    if entry is not None and entry.get("controller"):
        return str(entry["controller"])
    return settings(request).get("controller")


def parse_parameters(value: str) -> dict:
    """The ``name="value"`` parameters of a header after its scheme."""
    params = {}
    position = 0
    while position < len(value):
        match = PARAMETER.match(value, position)
        if match is None:
            raise NotAuthorized(401, "the header parameters are malformed")
        params[match.group(1)] = match.group(2)
        position = match.end()
    return params


def scheme_and_parameters(value: str, scheme: str) -> dict:
    """A header's parameters, if it uses ``scheme``."""
    name, _, rest = value.strip().partition(" ")
    if name.lower() != scheme:
        raise NotAuthorized(401, f'the header scheme is not "{scheme}"')
    return parse_parameters(rest)


def b64decode(value: str, *, url: bool = False) -> bytes:
    """Base64 or base64url, with or without padding."""
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded) if url else base64.b64decode(padded)


def parse_time(value) -> float | None:
    """Seconds since the epoch of an XML Schema dateTime, or None."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


async def check(request: web.Request) -> None:
    """Authorize a request by capability invocation; raise NotAuthorized."""
    config = http.config(request)
    public_url = config.public_url
    found = instance_url(public_url, request.path)
    if found is None:
        raise NotAuthorized(403, "this endpoint is not invoked with a capability")
    kind, name, target_root = found
    controller = await controller_of(request, kind, name)
    if not controller:
        raise NotAuthorized(403, "the instance has no capability controller")
    root = {
        "@context": jsonld.ZCAP_V1,
        "id": root_id(target_root),
        "controller": controller,
        "invocationTarget": target_root,
    }
    now = time.time()
    signer, invocation = await verify_signature(request, public_url, now)
    action = "read" if request.method in ("GET", "HEAD") else "write"
    if invocation.get("action") and invocation["action"] != action:
        raise NotAuthorized(403, f'the invoked action is not "{action}"')
    capability = invoked_capability(invocation)
    chain = await verify_chain(capability, root, now, request)
    tail = chain[-1]
    allowed = allowed_actions(tail)
    if allowed and action not in allowed:
        raise NotAuthorized(403, f'the capability does not allow "{action}"')
    target = public_url + request.raw_path
    if not valid_target(target, tail.get("invocationTarget")):
        raise NotAuthorized(403, "the request URL is not the capability's target")
    if not is_controller(tail, signer):
        raise NotAuthorized(403, "the signer does not control the invoked capability")


async def verify_signature(
    request: web.Request, public_url: str, now: float
) -> tuple[dict, dict]:
    """Verify the HTTP signature: the verification method and invocation params."""
    headers = {k.lower(): v for k, v in request.headers.items()}
    params = signature_parameters(headers, public_url, now)
    if "digest" in params["headers"]:
        verify_digest(headers.get("digest", ""), await request.read())
    text = signing_string(request, headers, params)
    try:
        method, _ = await retrieve_verification_method(
            params["keyId"],
            "capabilityInvocation",
            profile=request.app.get(http.PROFILE_KEY),
        )
    except ProblemError as error:
        raise NotAuthorized(401, f"the signing key: {error}") from None
    public_key = ed25519_key(method)
    try:
        key = Key.from_public_bytes(KeyAlg.ED25519, public_key)
        verified = key.verify_signature(text.encode(), b64decode(params["signature"]))
    except (AskarError, ValueError):
        verified = False
    if not verified:
        raise NotAuthorized(401, "the HTTP signature does not verify")
    invocation = scheme_and_parameters(headers.get("capability-invocation", ""), "zcap")
    return method, invocation


def signature_parameters(headers: dict, public_url: str, now: float) -> dict:
    """The Authorization header's signature parameters, checked."""
    params = scheme_and_parameters(headers.get("authorization", ""), "signature")
    if not params.get("keyId") or not params.get("signature"):
        raise NotAuthorized(401, "the signature has no keyId or signature")
    params["headers"] = (params.get("headers") or "(created)").lower().split()
    required = list(REQUIRED_HEADERS)
    if "content-type" in headers:
        required += ["content-type", "digest"]
    missing = [h for h in required if h not in params["headers"]]
    if missing:
        raise NotAuthorized(401, f"the signature does not cover {', '.join(missing)}")
    try:
        params["created"] = int(params["created"])
        params["expires"] = int(params["expires"])
    except (KeyError, ValueError):
        raise NotAuthorized(401, "the signature needs created and expires") from None
    if params["created"] > now + CLOCK_SKEW:
        raise NotAuthorized(401, "the signature was created in the future")
    if params["expires"] < now - CLOCK_SKEW:
        raise NotAuthorized(401, "the signature has expired")
    expected_host = urlsplit(public_url).netloc
    if headers.get("host") != expected_host:
        raise NotAuthorized(401, f"the host is not {expected_host}")
    return params


def signing_string(request: web.Request, headers: dict, params: dict) -> str:
    """The signed text: one ``name: value`` line per signed header."""
    pseudo = {
        "(key-id)": params["keyId"],
        "(created)": params["created"],
        "(expires)": params["expires"],
        "(request-target)": f"{request.method.lower()} {request.raw_path}",
    }
    lines = []
    for name in params["headers"]:
        if name in pseudo:
            lines.append(f"{name}: {pseudo[name]}")
        elif name in headers:
            lines.append(f"{name}: {headers[name]}")
        else:
            raise NotAuthorized(401, f"the signed header {name} is missing")
    return "\n".join(lines)


def ed25519_key(method: dict) -> bytes:
    """The raw Ed25519 public key of a verification method."""
    value = method.get("publicKeyMultibase")
    if isinstance(value, str) and value.startswith("z"):
        decoded = multikey.decode_multikey(base58.b58decode(value[1:]))
        if decoded and decoded[0] == multikey.ED25519:
            return decoded[1]
    raise NotAuthorized(401, "the signing key is not an Ed25519 Multikey")


def verify_digest(value: str, body: bytes) -> None:
    """The ``digest`` header is the body's SHA-256 (multihash or SHA-256=)."""
    key, _, encoded = value.partition("=")
    digest = hashlib.sha256(body).digest()
    if key == "mh":
        expected = "u" + base64.urlsafe_b64encode(b"\x12\x20" + digest).decode().rstrip(
            "="
        )
        ok = encoded == expected
    elif key.replace("-", "").lower() == "sha256":
        ok = encoded.strip(":") == base64.b64encode(digest).decode()
    else:
        ok = False
    if not ok:
        raise NotAuthorized(401, "the digest does not match the body")


def invoked_capability(invocation: dict):
    """The invoked capability: a root id, or a delegated capability."""
    if invocation.get("id"):
        return invocation["id"]
    encoded = invocation.get("capability")
    if not encoded:
        raise NotAuthorized(401, "the Capability-Invocation header has no capability")
    try:
        capability = json.loads(gzip.decompress(b64decode(encoded, url=True)))
    except (ValueError, OSError):
        raise NotAuthorized(
            401, "the invoked capability is not encoded properly"
        ) from None
    if not isinstance(capability, dict) or not capability.get("parentCapability"):
        raise NotAuthorized(403, "a root capability must be invoked by its id")
    return capability


def delegation_proof(capability: dict) -> dict:
    """The one capabilityDelegation proof of a delegated capability."""
    proofs = capability.get("proof")
    proofs = proofs if isinstance(proofs, list) else [proofs]
    found = [
        p
        for p in proofs
        if isinstance(p, dict) and p.get("proofPurpose") == "capabilityDelegation"
    ]
    if len(found) != 1:
        raise NotAuthorized(403, "a delegated capability needs one delegation proof")
    return found[0]


def check_delegated(capability: dict) -> None:
    """The data model of a delegated capability."""
    context = capability.get("@context")
    if not (isinstance(context, list) and context and context[0] == jsonld.ZCAP_V1):
        raise NotAuthorized(403, "a delegated capability's @context starts with zcap/v1")
    for key in ("id", "parentCapability", "invocationTarget"):
        value = capability.get(key)
        if not (isinstance(value, str) and ":" in value):
            raise NotAuthorized(403, f"a delegated capability's {key} is not a URI")
    if not capability.get("controller"):
        raise NotAuthorized(403, "a delegated capability has no controller")
    if parse_time(capability.get("expires")) is None:
        raise NotAuthorized(403, "a delegated capability needs a valid expires")
    if parse_time(delegation_proof(capability).get("created")) is None:
        raise NotAuthorized(403, "a delegation proof needs a valid created")


def dereference(capability, root: dict) -> list:
    """The chain from the root to the invoked capability."""
    if isinstance(capability, str):
        if capability != root["id"]:
            raise NotAuthorized(403, "the invoked root capability is not this instance's")
        return [root]
    chain = [capability]
    current = capability
    while True:
        check_delegated(current)
        links = chain_links(current, root, len(chain))
        if len(links) == 1:
            return [root, *chain]
        parent = links[-1]
        if any(parent["id"] == zcap.get("id") for zcap in chain):
            raise NotAuthorized(403, "the capability chain has a cycle")
        parent_links = delegation_proof(parent).get("capabilityChain") or []
        parent_ids = [
            link if isinstance(link, str) else link.get("id") for link in parent_links
        ]
        if parent_ids != links[:-1]:
            raise NotAuthorized(403, "the capability chain is inconsistent")
        chain.insert(0, parent)
        current = parent


def chain_links(capability: dict, root: dict, below: int) -> list:
    """A delegated capability's capabilityChain, checked.

    The chain lists the ids from the root to the parent, with the parent
    embedded when it is itself delegated. ``below`` counts the capabilities
    from this one to the invoked one.
    """
    links = delegation_proof(capability).get("capabilityChain")
    if not (isinstance(links, list) and links):
        raise NotAuthorized(403, "a delegation proof has no capabilityChain")
    # The chain names every capability above this one, the root included
    if len(links) + below > MAX_CHAIN_LENGTH:
        raise NotAuthorized(
            403, f"the capability chain is longer than {MAX_CHAIN_LENGTH}"
        )
    last = links[-1]
    if len(links) > 1:
        if not (isinstance(last, dict) and isinstance(last.get("id"), str)):
            raise NotAuthorized(403, "the chain must embed the parent capability")
        if not all(isinstance(link, str) for link in links[:-1]):
            raise NotAuthorized(403, "the chain's other entries must be ids")
    elif not isinstance(last, str):
        raise NotAuthorized(403, "the chain's root entry must be an id")
    last_id = last if isinstance(last, str) else last["id"]
    if last_id != capability["parentCapability"]:
        raise NotAuthorized(403, "the chain does not end with the parent capability")
    if links[0] != root["id"]:
        raise NotAuthorized(403, "the capability's root is not this instance's")
    return links


async def verify_chain(capability, root: dict, now: float, request: web.Request) -> list:
    """Verify the delegations from the root to the invoked capability."""
    chain = dereference(capability, root)
    for parent, zcap in zip(chain, chain[1:]):
        proof = delegation_proof(zcap)
        unsecured = {k: v for k, v in zcap.items() if k != "proof"}
        result = await ed25519_signature_2020.verify_proof(
            copy.deepcopy(unsecured), proof, profile=request.app.get(http.PROFILE_KEY)
        )
        if not result.verified:
            raise NotAuthorized(403, "a delegation proof does not verify")
        method, _ = await retrieve_verification_method(
            proof.get("verificationMethod"),
            "capabilityDelegation",
            profile=request.app.get(http.PROFILE_KEY),
        )
        if not is_controller(parent, method):
            raise NotAuthorized(403, "a capability was delegated by a non-controller")
        if not narrower_actions(allowed_actions(zcap), allowed_actions(parent)):
            raise NotAuthorized(403, "a capability allows more actions than its parent")
        if not valid_target(zcap["invocationTarget"], parent.get("invocationTarget")):
            raise NotAuthorized(403, "a capability's target is wider than its parent's")
        expires = parse_time(zcap["expires"])
        if expires < now - CLOCK_SKEW:
            raise NotAuthorized(403, "a capability in the chain has expired")
        if "parentCapability" in parent and expires > parse_time(parent["expires"]):
            raise NotAuthorized(403, "a capability expires after its parent")
        created = parse_time(proof["created"])
        if created > now + CLOCK_SKEW:
            raise NotAuthorized(403, "a capability was delegated in the future")
        if "parentCapability" in parent and created < parse_time(
            delegation_proof(parent)["created"]
        ):
            raise NotAuthorized(403, "a capability was delegated before its parent")
    return chain


def allowed_actions(capability: dict) -> list:
    """The capability's allowedAction values (none: any action)."""
    value = capability.get("allowedAction")
    if not value:
        return []
    return value if isinstance(value, list) else [value]


def narrower_actions(actions: list, parent_actions: list) -> bool:
    """A delegated capability's actions are within its parent's."""
    if not parent_actions:
        return True
    return bool(actions) and all(action in parent_actions for action in actions)


def valid_target(target: str, base) -> bool:
    """The target is the base target, or narrower (a path or a query)."""
    if not isinstance(base, str):
        return False
    if target == base:
        return True
    prefixes = (base + "&",) if "?" in base else (base + "/", base + "?")
    return target.startswith(prefixes)


def is_controller(capability: dict, method: dict) -> bool:
    """The verification method, or its controller, controls the capability."""
    controllers = capability.get("controller")
    controllers = controllers if isinstance(controllers, list) else [controllers]
    return method.get("controller") in controllers or method.get("id") in controllers
