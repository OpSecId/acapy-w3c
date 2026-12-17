"""OAuth 2.0 authorization for the VCALM endpoints.

Spec: VCALM v1.0, 2.4 Configurations, Authorization
https://www.w3.org/TR/vcalm/#configurations

- "If the OAuth 2.0 Authorization Framework [RFC6749] is used for
  authorization, the access tokens used by clients are expected to be OAuth
  2.0 Bearer Tokens [RFC6750] ... Any valid OAuth 2.0 grant type can be used
  to request the access tokens."
- VCALM OAuth 2.0 Scope Syntax: ``scope = operation ":" path-absolute``,
  ``operation = "read" / "write"``. "The read operation enables actions that
  do not create or update resources ... on the provided path, or on any path
  containing the provided path as a prefix. The write operation enables
  actions that create and/or update resources".

This module is the authorization server (client credentials grant, RFC 6749
4.4, at ``POST /oauth2/token``, with RFC 8414 metadata) and the resource
server check. With ``oauth2.required`` set, a request to an endpoint whose
expected caller is a coordinator or administrator (VCALM 3.1 Component
Overview) needs a Bearer token (RFC 6750 2.1) whose scope allows it: GET is
read, other methods are write. The audience given when the token was
requested, an instance URL, pins the token to that instance; scope paths
are then relative to it. Endpoints anyone may call (taking part in an
exchange, its protocols and request, invite responses, interaction URLs,
status list credentials, callbacks) stay open.

Configuration (``oauth2`` in the plugin section)::

    {"required": true,
     "clients": [{"client_id": "suite",
                  "client_secret_sha256": "<hex SHA-256 of the secret>",
                  "scopes": ["read:/", "write:/"]}],
     "token_lifetime": 3600}

Client secrets are not kept in the configuration, only their SHA-256.
"""

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import time
from urllib.parse import urlsplit

from aiohttp import web

from .. import http

TOKENS = "oauth2-token"
DEFAULT_LIFETIME = 3600
SCOPE = re.compile(r"(read|write):(/[^\s]*)")
# Endpoints that need no authorization: (method, path pattern)
OPEN = [
    ("GET", re.compile(r"/statuses/[^/]+/status-lists/[^/]+")),
    ("POST", re.compile(r"/workflows/[^/]+/exchanges/[^/]+")),
    ("GET", re.compile(r"/workflows/[^/]+/exchanges/[^/]+/(protocols|request)")),
    ("POST", re.compile(r"/workflows/[^/]+/exchanges/[^/]+/invite-request/response")),
    ("GET", re.compile(r"/interactions/[^/]+")),
    ("POST", re.compile(r"/callbacks/[^/]+")),
]
# Path prefixes of the VCALM services this check covers
PROTECTED = re.compile(
    r"/(issuers|verifiers|holders|statuses|workflows|interactions)(/|$)"
)


def settings(request: web.Request) -> dict:
    """The oauth2 configuration (empty when OAuth 2.0 is not configured)."""
    return http.config(request).oauth2 or {}


def digest(value: str) -> str:
    """Hex SHA-256 of a string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# Authorization server


def token_error(error: str, description: str, status: int = 400) -> web.Response:
    """RFC 6749 5.2 Error Response."""
    response = http.json_response(
        {"error": error, "error_description": description}, status
    )
    response.headers["Cache-Control"] = "no-store"
    if status == 401:
        response.headers["WWW-Authenticate"] = 'Basic realm="token"'
    return response


def client_credentials(request: web.Request, form) -> tuple[str | None, str | None]:
    """The client id and secret: HTTP Basic (RFC 6749 2.3.1) or the body."""
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(header[6:], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None, None
        client_id, _, secret = decoded.partition(":")
        return client_id, secret
    return form.get("client_id"), form.get("client_secret")


def authenticate(request: web.Request, form) -> dict | None:
    """The configured client the request authenticates as, or None."""
    client_id, secret = client_credentials(request, form)
    if not client_id or secret is None:
        return None
    for client in settings(request).get("clients", []):
        if client.get("client_id") == client_id and hmac.compare_digest(
            str(client.get("client_secret_sha256", "")), digest(secret)
        ):
            return client
    return None


def granted_scopes(client: dict, requested: str | None) -> list[str] | None:
    """The scopes to grant: the requested ones if the client has them all.

    RFC 6749 3.3: "If the client omits the scope parameter ... the
    authorization server MUST either process the request using a pre-defined
    default value or fail"; the default is every scope of the client.
    """
    allowed = list(client.get("scopes", []))
    if requested is None:
        return allowed
    wanted = requested.split()
    if not wanted or not set(wanted) <= set(allowed):
        return None
    return wanted


async def token(request: web.Request) -> web.Response:
    """Issue an access token (client credentials grant).

    POST /oauth2/token
    RFC 6749 4.4.2 Access Token Request, 5.1 Successful Response
    """
    if not settings(request).get("clients"):
        return token_error("unauthorized_client", "no OAuth 2.0 clients", 400)
    if request.content_type != "application/x-www-form-urlencoded":
        return token_error("invalid_request", "the body is not form-urlencoded")
    form = await request.post()
    client = authenticate(request, form)
    if client is None:
        return token_error("invalid_client", "client authentication failed", 401)
    if form.get("grant_type") != "client_credentials":
        return token_error("unsupported_grant_type", "only client_credentials")
    scopes = granted_scopes(client, form.get("scope"))
    if scopes is None:
        return token_error("invalid_scope", "a requested scope is not allowed")
    audience = form.get("audience") or None
    config = http.config(request)
    servers = [config.server_url, config.dashboard_url]
    if audience is not None and not any(
        url and audience.startswith(url + "/") for url in servers
    ):
        return token_error("invalid_target", "audience is not a URL of this server")
    lifetime = int(settings(request).get("token_lifetime", DEFAULT_LIFETIME))
    access_token = secrets.token_urlsafe(32)
    # Only a digest of the token is stored
    await http.store(request).put(
        TOKENS,
        digest(access_token),
        {
            "client_id": client["client_id"],
            "scopes": scopes,
            "audience": audience,
            "expires": time.time() + lifetime,
        },
    )
    response = http.json_response(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": lifetime,
            "scope": " ".join(scopes),
        }
    )
    # RFC 6749 5.1: "Cache-Control header field with a value of no-store"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


async def metadata(request: web.Request) -> web.Response:
    """Authorization server metadata.

    GET /.well-known/oauth-authorization-server
    RFC 8414 2. Authorization Server Metadata
    """
    public = http.config(request).public_url
    return http.json_response(
        {
            "issuer": public,
            "token_endpoint": f"{public}/oauth2/token",
            "grant_types_supported": ["client_credentials"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
            ],
        }
    )


# Resource server


def needs_token(request: web.Request) -> bool:
    """Whether the endpoint's expected caller must be authorized."""
    path = request.path
    if not PROTECTED.match(path):
        return False
    return not any(
        request.method == method and pattern.fullmatch(path) for method, pattern in OPEN
    )


def allows(record: dict, request: web.Request, operation: str | None = None) -> bool:
    """Whether a token's audience and scopes allow the request.

    The operation is read for GET and HEAD and write otherwise, unless given.
    """
    if operation is None:
        operation = "read" if request.method in ("GET", "HEAD") else "write"
    path = request.path
    audience = record.get("audience")
    if audience:
        audience_path = urlsplit(audience).path.rstrip("/")
        if path != audience_path and not path.startswith(audience_path + "/"):
            return False
        path = path[len(audience_path) :] or "/"
    for scope in record.get("scopes", []):
        match = SCOPE.fullmatch(scope)
        if match is None or match.group(1) != operation:
            continue
        prefix = match.group(2)
        if prefix == "/" or path == prefix or path.startswith(prefix.rstrip("/") + "/"):
            return True
    return False


def challenge(status: int, error: str, description: str) -> web.Response:
    """RFC 6750 3. The WWW-Authenticate Response Header Field."""
    response = http.json_response(
        {
            "type": http.ABOUT_BLANK,
            "title": "Unauthorized" if status == 401 else "Forbidden",
            "detail": description,
            "status": status,
        },
        status,
    )
    response.headers["WWW-Authenticate"] = (
        f'Bearer error="{error}", error_description="{description}"'
    )
    return response


@web.middleware
async def middleware(request: web.Request, handler):
    """Require a Bearer token where the configuration asks for one."""
    if not settings(request).get("required") or not needs_token(request):
        return await handler(request)
    header = request.headers.get("Authorization", "")
    if not header.lower().startswith("bearer "):
        # RFC 6750 3.1: a request without authentication information gets
        # no error code
        response = challenge(401, "invalid_request", "a Bearer token is required")
        response.headers["WWW-Authenticate"] = "Bearer"
        return response
    record = await http.store(request).get(TOKENS, digest(header[7:].strip()))
    if record is None or record["expires"] <= time.time():
        return challenge(401, "invalid_token", "the access token is not valid")
    audience = record.get("audience")
    if audience and not audience.startswith(http.config(request).public_url + "/"):
        return challenge(403, "invalid_token", "the token is for another server")
    if not allows(record, request):
        return challenge(
            403, "insufficient_scope", "the token's scope does not allow this"
        )
    return await handler(request)
