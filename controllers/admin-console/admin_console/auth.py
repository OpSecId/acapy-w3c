"""Console sessions and permissions.

Signing in with a ``did:key`` (Ed25519) gives a read-only session. To add
permissions, the session asks for a challenge naming the scopes it wants;
signing that text with the DID's key and pasting the signature adds them,
if ``CONSOLE_GRANTS`` grants them to that DID.

Scopes:

- ``read``: every session has it. Read the index and the agent's records,
  and verify credentials and presentations.
- ``create``: issue credentials, create presentations, workflows,
  exchanges, interaction URLs and status lists.
- ``manage``: update credential status, delete credentials.
"""

import base64
import binascii
import hashlib
import re
import secrets
import time
from datetime import datetime, timezone

import base58
from aiohttp import web
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import context
from .problems import Problem, handler, json_response, only_keys, read_json

COOKIE = "console_session"
SESSION_LIFETIME = 12 * 3600
CHALLENGE_LIFETIME = 600
SCOPES = ("read", "create", "manage")
GRANTABLE = ("create", "manage")
DID_KEY = re.compile(r"did:key:z[1-9A-HJ-NP-Za-km-z]+")
# Multicodec ed25519-pub, as an unsigned varint
ED25519_PUB = b"\xed\x01"


class AuthError(Exception):
    """A refused request: 401 without a session, 403 without the scope."""

    def __init__(self, status: int, detail: str):
        """Create the error."""
        super().__init__(detail)
        self.status = status
        self.detail = detail


def digest(value: str) -> str:
    """Hex SHA-256 of a string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def ed25519_key(did: str) -> bytes:
    """The raw Ed25519 public key of a did:key; ValueError for anything else."""
    if not isinstance(did, str) or not DID_KEY.fullmatch(did):
        raise ValueError("not a did:key with a base58-btc key")
    try:
        decoded = base58.b58decode(did[len("did:key:z") :])
    except ValueError as error:
        raise ValueError(f"not a valid did:key: {error}") from error
    if not decoded.startswith(ED25519_PUB) or len(decoded) != 34:
        raise ValueError("the did:key is not an Ed25519 key")
    return decoded[2:]


def decode_signature(text: str) -> bytes:
    """A 64-byte signature: multibase (z, u), hex or base64; ValueError else."""
    text = "".join(str(text).split())
    candidates = []
    if text.startswith("z"):
        candidates.append(lambda: base58.b58decode(text[1:]))
    if text.startswith("u"):
        candidates.append(lambda: unpadded_base64url(text[1:]))
    candidates.append(lambda: bytes.fromhex(text))
    candidates.append(
        lambda: unpadded_base64url(text.replace("+", "-").replace("/", "_"))
    )
    for decode in candidates:
        try:
            value = decode()
        except (ValueError, binascii.Error):
            continue
        if len(value) == 64:
            return value
    raise ValueError("the signature is not 64 bytes in multibase, hex or base64")


def unpadded_base64url(text: str) -> bytes:
    """Decode base64url with or without padding."""
    text = text.rstrip("=")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify(did: str, message: str, signature: str) -> bool:
    """Whether the signature is the DID's Ed25519 signature of the message."""
    try:
        public = Ed25519PublicKey.from_public_bytes(ed25519_key(did))
        public.verify(decode_signature(signature), message.encode("utf-8"))
        return True
    except (ValueError, InvalidSignature):
        return False


def timestamp(seconds: float) -> str:
    """An RFC 3339 UTC time, to the second."""
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def granted(settings, did: str) -> set[str]:
    """The scopes the settings let a DID add to its session."""
    return {scope for scope in settings.grants.get(did, []) if scope in GRANTABLE}


# Sessions


def session_of(request: web.Request) -> tuple[str, dict] | None:
    """The request's session record and its name, or None."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    name = digest(token)
    record = context.storage(request).session(name)
    return (name, record) if record is not None else None


def session_view(record: dict | None, settings) -> dict:
    """What the page is told about a session."""
    if record is None:
        return {"did": None, "scopes": []}
    return {
        "did": record["did"],
        "scopes": record["scopes"],
        "grantable": sorted(granted(settings, record["did"])),
        "expires": timestamp(record["expires"]),
    }


async def get_session(request: web.Request) -> web.Response:
    """GET /session: the current session (``did`` is null without one)."""
    found = session_of(request)
    return json_response(
        session_view(found[1] if found else None, context.settings(request))
    )


@handler
async def sign_in(request: web.Request) -> web.Response:
    """POST /session ``{"did": "did:key:..."}``: a read-only session."""
    body = await read_json(request)
    only_keys(body, {"did"}, "the request body")
    try:
        ed25519_key(body.get("did"))
    except ValueError as error:
        raise Problem(f"did: {error}") from error
    token = secrets.token_urlsafe(32)
    record = {
        "did": body["did"],
        "scopes": ["read"],
        "expires": time.time() + SESSION_LIFETIME,
    }
    context.storage(request).put_session(digest(token), record)
    settings = context.settings(request)
    response = json_response(session_view(record, settings), 201)
    response.set_cookie(
        COOKIE,
        token,
        max_age=SESSION_LIFETIME,
        httponly=True,
        samesite="Strict",
        secure=settings.base_url.startswith("https:"),
        path="/",
    )
    return response


async def sign_out(request: web.Request) -> web.Response:
    """DELETE /session."""
    found = session_of(request)
    if found:
        context.storage(request).delete_session(found[0])
    response = web.Response(status=204)
    response.del_cookie(COOKIE, path="/")
    return response


def challenge_text(origin: str, did: str, scopes: list, nonce: str, expires: str) -> str:
    """The text a DID signs to add scopes to its session."""
    return (
        f"Add permissions to a console session\n"
        f"origin: {origin}\n"
        f"did: {did}\n"
        f"scopes: {' '.join(scopes)}\n"
        f"nonce: {nonce}\n"
        f"expires: {expires}\n"
    )


@handler
async def create_challenge(request: web.Request) -> web.Response:
    """POST /session/challenge ``{"scopes": [...]}``: the text to sign."""
    found = session_of(request)
    if found is None:
        raise Problem("sign in first", status=401, title="Unauthorized")
    name, record = found
    body = await read_json(request)
    only_keys(body, {"scopes"}, "the request body")
    scopes = body.get("scopes")
    if not isinstance(scopes, list) or not scopes or set(scopes) - set(GRANTABLE):
        raise Problem(f"scopes is not a list of {', '.join(GRANTABLE)}")
    settings = context.settings(request)
    missing = set(scopes) - granted(settings, record["did"])
    if missing:
        raise Problem(
            f"{record['did']} is not granted {', '.join(sorted(missing))} "
            "(CONSOLE_GRANTS)",
            status=403,
            title="Forbidden",
        )
    expires = time.time() + CHALLENGE_LIFETIME
    text = challenge_text(
        settings.base_url,
        record["did"],
        sorted(scopes),
        secrets.token_urlsafe(16),
        timestamp(expires),
    )
    record["challenge"] = {"text": text, "scopes": sorted(scopes), "expires": expires}
    context.storage(request).put_session(name, record)
    return json_response({"challenge": text, "expires": timestamp(expires)})


@handler
async def add_permissions(request: web.Request) -> web.Response:
    """POST /session/signature ``{"signature": ...}``: add the challenge's scopes."""
    found = session_of(request)
    if found is None:
        raise Problem("sign in first", status=401, title="Unauthorized")
    name, record = found
    body = await read_json(request)
    only_keys(body, {"signature"}, "the request body")
    pending = record.get("challenge")
    if not pending or pending["expires"] <= time.time():
        raise Problem("no open challenge: ask for a new one")
    if not verify(record["did"], pending["text"], body.get("signature", "")):
        raise Problem(
            "the signature is not the session DID's Ed25519 signature of the challenge"
        )
    record["scopes"] = [
        s for s in SCOPES if s in set(record["scopes"]) | set(pending["scopes"])
    ]
    record.pop("challenge")
    context.storage(request).put_session(name, record)
    return json_response(session_view(record, context.settings(request)))


# Access


def check(request: web.Request, level: str) -> None:
    """Refuse the request unless its session has the scope."""
    if level == "open":
        return
    found = session_of(request)
    if found is None:
        raise AuthError(401, "sign in with a did:key")
    if level not in found[1]["scopes"]:
        raise AuthError(403, f"this needs the {level} permission")
