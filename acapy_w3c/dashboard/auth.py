"""Dashboard sessions and permissions.

Signing in with a ``did:key`` (Ed25519) gives a read-only session. To add
permissions, the session asks for a challenge naming the scopes it wants;
signing that text with the DID's key and pasting the signature adds them,
if the configuration grants them to that DID (``dashboard.grants``).

Scopes:

- ``read``: every session has it. GET the implementation's records, and
  verify credentials and presentations.
- ``create``: issue credentials, create presentations, workflows,
  exchanges, interaction URLs and status lists.
- ``manage``: update credential status, delete credentials and
  presentations.

A request may also carry an OAuth 2.0 Bearer token from the plugin's token
endpoint (VCALM 2.4), as the test suites do: a ``read:`` scope gives read,
a ``write:`` scope gives create and manage, within the token's audience.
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
from aries_askar import Key, KeyAlg

from ..specs.did_resolution.v1_0.methods import key as did_key_method
from ..specs.vcalm.v1_0 import http
from ..specs.vcalm.v1_0.auth import oauth2

SESSIONS = "dashboard-session"
COOKIE = "dashboard_session"
SESSION_LIFETIME = 12 * 3600
CHALLENGE_LIFETIME = 600
SCOPES = ("read", "create", "manage")
GRANTABLE = ("create", "manage")
DID_KEY = re.compile(r"did:key:z[1-9A-HJ-NP-Za-km-z]+")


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
        codec, raw = did_key_method.decode_public_key(did[len("did:key:") :])
    except Exception as error:  # noqa: BLE001 - the method raises its own type
        raise ValueError(f"not a valid did:key: {error}") from error
    if codec != did_key_method.ED25519_PUB or len(raw) != 32:
        raise ValueError("the did:key is not an Ed25519 key")
    return raw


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
    return base64.urlsafe_b64decode(text.rstrip("=") + "=" * (-len(text.rstrip("=")) % 4))


def verify(did: str, message: str, signature: str) -> bool:
    """Whether the signature is the DID's Ed25519 signature of the message."""
    try:
        public = Key.from_public_bytes(KeyAlg.ED25519, ed25519_key(did))
        return public.verify_signature(
            message.encode("utf-8"), decode_signature(signature)
        )
    except ValueError:
        return False


def timestamp(seconds: float) -> str:
    """An RFC 3339 UTC time, to the second."""
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def granted(config, did: str) -> set[str]:
    """The scopes the configuration lets a DID add to its session."""
    grants = (config.dashboard or {}).get("grants") or {}
    return {scope for scope in grants.get(did, []) if scope in GRANTABLE}


# Sessions


async def session_of(request: web.Request) -> tuple[str, dict] | None:
    """The request's session record and its name, or None."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    name = digest(token)
    record = await http.store(request).get(SESSIONS, name)
    if record is None or record["expires"] <= time.time():
        return None
    return name, record


def session_view(record: dict | None, config) -> dict:
    """What the page is told about a session."""
    if record is None:
        return {"did": None, "scopes": []}
    return {
        "did": record["did"],
        "scopes": record["scopes"],
        "grantable": sorted(granted(config, record["did"])),
        "expires": timestamp(record["expires"]),
    }


async def get_session(request: web.Request) -> web.Response:
    """GET /session: the current session (``did`` is null without one)."""
    found = await session_of(request)
    return http.json_response(
        session_view(found[1] if found else None, http.config(request))
    )


@http.handler
async def sign_in(request: web.Request) -> web.Response:
    """POST /session ``{"did": "did:key:..."}``: a read-only session."""
    body = await http.read_json(request)
    http.only_keys(body, {"did"}, "the request body")
    try:
        ed25519_key(body.get("did"))
    except ValueError as error:
        raise http.BadRequest(f"did: {error}") from error
    token = secrets.token_urlsafe(32)
    record = {
        "did": body["did"],
        "scopes": ["read"],
        "expires": time.time() + SESSION_LIFETIME,
    }
    await http.store(request).put(SESSIONS, digest(token), record)
    response = http.json_response(session_view(record, http.config(request)), 201)
    response.set_cookie(
        COOKIE,
        token,
        max_age=SESSION_LIFETIME,
        httponly=True,
        samesite="Strict",
        secure=http.config(request).public_url.startswith("https:"),
        path="/",
    )
    return response


async def sign_out(request: web.Request) -> web.Response:
    """DELETE /session."""
    found = await session_of(request)
    if found:
        await http.store(request).delete(SESSIONS, found[0])
    response = web.Response(status=204)
    response.del_cookie(COOKIE, path="/")
    return response


def challenge_text(origin: str, did: str, scopes: list, nonce: str, expires: str) -> str:
    """The text a DID signs to add scopes to its session."""
    return (
        f"Add permissions to a dashboard session\n"
        f"origin: {origin}\n"
        f"did: {did}\n"
        f"scopes: {' '.join(scopes)}\n"
        f"nonce: {nonce}\n"
        f"expires: {expires}\n"
    )


@http.handler
async def create_challenge(request: web.Request) -> web.Response:
    """POST /session/challenge ``{"scopes": [...]}``: the text to sign."""
    found = await session_of(request)
    if found is None:
        raise http.BadRequest("sign in first", status=401, title="Unauthorized")
    name, record = found
    body = await http.read_json(request)
    http.only_keys(body, {"scopes"}, "the request body")
    scopes = body.get("scopes")
    if not isinstance(scopes, list) or not scopes or set(scopes) - set(GRANTABLE):
        raise http.BadRequest(f"scopes is not a list of {', '.join(GRANTABLE)}")
    config = http.config(request)
    missing = set(scopes) - granted(config, record["did"])
    if missing:
        raise http.BadRequest(
            f"{record['did']} is not granted {', '.join(sorted(missing))} "
            "(dashboard.grants)",
            status=403,
            title="Forbidden",
        )
    expires = time.time() + CHALLENGE_LIFETIME
    text = challenge_text(
        config.public_url,
        record["did"],
        sorted(scopes),
        secrets.token_urlsafe(16),
        timestamp(expires),
    )
    record["challenge"] = {"text": text, "scopes": sorted(scopes), "expires": expires}
    await http.store(request).put(SESSIONS, name, record)
    return http.json_response({"challenge": text, "expires": timestamp(expires)})


@http.handler
async def add_permissions(request: web.Request) -> web.Response:
    """POST /session/signature ``{"signature": ...}``: add the challenge's scopes."""
    found = await session_of(request)
    if found is None:
        raise http.BadRequest("sign in first", status=401, title="Unauthorized")
    name, record = found
    body = await http.read_json(request)
    http.only_keys(body, {"signature"}, "the request body")
    pending = record.get("challenge")
    if not pending or pending["expires"] <= time.time():
        raise http.BadRequest("no open challenge: ask for a new one")
    if not verify(record["did"], pending["text"], body.get("signature", "")):
        raise http.BadRequest(
            "the signature is not the session DID's Ed25519 signature of the challenge"
        )
    record["scopes"] = [
        s for s in SCOPES if s in set(record["scopes"]) | set(pending["scopes"])
    ]
    record.pop("challenge")
    await http.store(request).put(SESSIONS, name, record)
    return http.json_response(session_view(record, http.config(request)))


# Access


async def bearer_scopes(request: web.Request, header: str) -> set[str] | None:
    """The scopes an OAuth 2.0 Bearer token gives this request, or None."""
    record = await http.store(request).get(
        oauth2.TOKENS, oauth2.digest(header[7:].strip())
    )
    if record is None or record["expires"] <= time.time():
        return None
    audience = record.get("audience")
    if audience and not audience.startswith(http.config(request).public_url + "/"):
        return set()
    scopes = set()
    for operation, level in (("read", {"read"}), ("write", {"create", "manage"})):
        if oauth2.allows(record, request, operation=operation):
            scopes |= level
    return scopes


async def check(request: web.Request, level: str) -> None:
    """Refuse the request unless its session or token has the scope."""
    if level == "open":
        return
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        scopes = await bearer_scopes(request, header)
        if scopes is None:
            raise AuthError(401, "the access token is not valid")
    else:
        found = await session_of(request)
        if found is None:
            raise AuthError(401, "sign in with a did:key, or send a Bearer token")
        scopes = set(found[1]["scopes"])
    if level not in scopes:
        raise AuthError(403, f"this needs the {level} permission")
