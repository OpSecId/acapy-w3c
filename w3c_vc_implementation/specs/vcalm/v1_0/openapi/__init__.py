"""OpenAPI document and Swagger UI for the public server.

Spec: VCALM v1.0, 3. HTTP API. The specification publishes an OpenAPI
document for its endpoints (``spec/oas.yaml``, copied from
https://github.com/w3c/vcalm; see ``spec/README.md``).

``GET /openapi.json`` serves an OpenAPI 3.0 document for the routes this
server has. Each VCALM operation is the specification's own, placed under the
instance it belongs to (VCALM 2.3 Instances: "the /credentials/issue endpoint
can be provided at the end of a longer URL such as
/instances/12345/credentials/issue"), with the instance's path parameter
added. Routes the specification does not describe (the OAuth 2.0 endpoints,
issuer descriptions, DID resolution) have short descriptions of their own.
``servers`` is the server's public URL. With OAuth 2.0 clients configured,
the operations that need a token name a client credentials scheme. Each
operation is tagged with the service it belongs to (``TAGS``), in place of
the specification's tags, which group operations by resource. A
specification summary too long for Swagger UI's operation list is replaced
by a short one (``SUMMARIES``) and kept at the start of the description.

``GET /docs`` serves Swagger UI for that document, from the Swagger UI files
that ACA-Py's ``aiohttp_apispec`` dependency installs.
"""

import copy
import functools
import importlib.util
import inspect
from pathlib import Path

import yaml
from aiohttp import web

from .. import http
from ..auth import middleware, oauth2, zcap

SPEC_DIR = Path(__file__).parent / "spec"
SPEC_FILE = SPEC_DIR / "oas.yaml"
DOCUMENT_PATH = "/openapi.json"
DOCS_PATH = "/docs"
SECURITY_SCHEME = "oAuth2"
ZCAP_SCHEME = "zCap"


def instance(name: str, description: str) -> dict:
    """The path parameter naming an instance."""
    return {
        "in": "path",
        "name": name,
        "required": True,
        "description": description,
        "schema": {"type": "string"},
    }


ISSUER = ("/issuers/{issuerId}", instance("issuerId", "The issuer instance"))
VERIFIER = ("/verifiers/{verifierId}", instance("verifierId", "The verifier instance"))
HOLDER = ("/holders/{holderId}", instance("holderId", "The holder instance"))
STATUS = ("/statuses/{statusId}", instance("statusId", "The status instance"))

# The instance each of the specification's paths belongs to, or None for the
# workflow service, whose paths are used as they are
INSTANCES = {
    "/credentials/issue": ISSUER,
    "/credentials/{id}": ISSUER,
    "/credentials/status": STATUS,
    "/status-lists": STATUS,
    "/status-lists/{id}": STATUS,
    "/credentials/verify": VERIFIER,
    "/presentations/verify": VERIFIER,
    "/challenges": VERIFIER,
    "/credentials/derive": HOLDER,
    "/presentations": HOLDER,
    "/presentations/{id}": HOLDER,
}
# The invite request response (VCALM 3.6.7) is an exchange's endpoint here
INVITE_RESPONSE = "/{inviteId}/invite-request/response"
EXCHANGE = "/workflows/{localWorkflowId}/exchanges/{localExchangeId}"
EXCHANGE_PARAMETERS = [
    {"$ref": "./components/parameters/path/LocalWorkflowId.yml"},
    {"$ref": "./components/parameters/path/LocalExchangeId.yml"},
]

# The document's tags, in order: one per service, by the path prefix of its
# operations
TAGS = [
    ("/issuers/", "Issuer", "Issue credentials and manage issued ones (VCALM 3.2)."),
    ("/statuses/", "Status", "Status lists and status updates (VCALM Appendix E)."),
    ("/verifiers/", "Verifier", "Verify credentials and presentations (VCALM 3.3)."),
    ("/holders/", "Holder", "Derive credentials and create presentations (VCALM 3.5)."),
    ("/workflows", "Workflows", "Workflows and their exchanges (VCALM 3.6)."),
    ("/oauth2/", "Authorization", "OAuth 2.0 client credentials (VCALM 2.4)."),
    ("/.well-known/oauth-authorization-server", "Authorization", None),
    ("/1.0/identifiers/", "DID Resolution", "Resolve DIDs (DID Resolution 9.1)."),
]


# Short summaries for the specification's long ones, by operationId
SUMMARIES = {
    "getCredential": "Get a credential.",
    "deleteCredential": "Delete a credential.",
    "challenge": "Create a challenge.",
    "participateInExchange": "Participate in an exchange.",
    "receiveInvitationResponse": "Respond to an invite request.",
}


def shortened(operation: dict) -> dict:
    """The operation with a short summary, its long one opening the description."""
    short = SUMMARIES.get(operation.get("operationId"))
    if short is None:
        return operation
    summary = operation.get("summary", "").strip()
    description = operation.get("description", "").strip()
    # A description that repeats the summary's start adds nothing
    if description and not summary.startswith(description):
        summary = f"{summary}\n\n{description}"
    return {**operation, "summary": short, "description": summary}


def tag_of(path: str) -> str | None:
    """The tag of the service a path belongs to."""
    for prefix, name, _ in TAGS:
        if path.startswith(prefix):
            return name
    return None


# Operations the specification does not describe: (method, path) -> operation
EXTRA = {
    ("post", "/oauth2/token"): {
        "summary": "Issue an access token (OAuth 2.0 client credentials grant).",
        "description": "VCALM 2.4; RFC 6749 4.4. Form-encoded `grant_type`, "
        "`client_id`, `client_secret` and optional `scope`.",
        "requestBody": {
            "content": {
                "application/x-www-form-urlencoded": {
                    "schema": {
                        "type": "object",
                        "required": ["grant_type"],
                        "properties": {
                            "grant_type": {
                                "type": "string",
                                "enum": ["client_credentials"],
                            },
                            "client_id": {"type": "string"},
                            "client_secret": {"type": "string"},
                            "scope": {"type": "string"},
                        },
                    }
                }
            }
        },
        "responses": {
            "200": {"description": "The access token (RFC 6749 5.1)."},
            "400": {"description": "A token error (RFC 6749 5.2)."},
            "401": {"description": "The client is not authenticated."},
        },
    },
    ("get", "/.well-known/oauth-authorization-server"): {
        "summary": "Authorization server metadata (RFC 8414).",
        "responses": {"200": {"description": "The metadata."}},
    },
    ("get", "/issuers/{issuerId}"): {
        "summary": "Describe an issuer instance.",
        "description": "Administration endpoint (VCALM 2.3): the instance's DID, "
        "verification method and cryptosuites.",
        "parameters": [ISSUER[1]],
        "responses": {
            "200": {"description": "The issuer instance."},
            "404": {"description": "No such issuer instance."},
        },
    },
    ("get", "/1.0/identifiers/{did}"): {
        "summary": "Resolve a DID (DID Resolution 9.1, HTTPS binding).",
        "description": "With `Accept: application/did-resolution` (or none) the "
        "full DID resolution result; with a DID document media type, the "
        "document alone.",
        "parameters": [
            {
                "in": "path",
                "name": "did",
                "required": True,
                "description": "The DID, for example a did:key",
                "schema": {"type": "string"},
            }
        ],
        "responses": {
            "200": {"description": "The DID resolution result or document."},
            "400": {"description": "The DID is not valid."},
            "404": {"description": "The DID was not found."},
            "501": {"description": "The DID method is not supported."},
        },
    },
}
METHODS = ("get", "post", "put", "delete", "patch")


@functools.cache
def specification() -> dict:
    """The specification's OpenAPI document, with its other files inlined.

    A ``$ref`` to another file is replaced by what it points to. A ``$ref``
    within ``oas.yaml`` itself (``#/components/schemas/...``) is kept: those
    components are part of the document.
    """
    return inline(read(SPEC_FILE), SPEC_FILE)


@functools.cache
def read(path: Path) -> dict:
    """A YAML file of the specification."""
    with path.open(encoding="utf-8") as file:
        return yaml.safe_load(file)


def inline(node, base: Path, seen: tuple = ()):
    """``node`` with its references to other files replaced."""
    if isinstance(node, list):
        return [inline(item, base, seen) for item in node]
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if isinstance(ref, str):
        location, _, pointer = ref.partition("#")
        target = (base.parent / location).resolve() if location else base
        if target != SPEC_FILE:
            key = (target, pointer)
            if key in seen:
                # A schema that contains itself: leave it open
                return {}
            found = read(target)
            for part in filter(None, pointer.split("/")):
                found = found[part.replace("~1", "/").replace("~0", "~")]
            return inline(copy.deepcopy(found), target, (*seen, key))
    return {key: inline(value, base, seen) for key, value in node.items()}


def operations() -> dict:
    """The specification's operations, by (method, path on this server)."""
    spec = specification()
    found = {}
    for path, item in spec["paths"].items():
        shared = item.get("parameters", [])
        for method in METHODS:
            if method not in item:
                continue
            operation = copy.deepcopy(item[method])
            parameters = shared + operation.get("parameters", [])
            if path == INVITE_RESPONSE:
                path_here = EXCHANGE + "/invite-request/response"
                parameters = inline(EXCHANGE_PARAMETERS, SPEC_FILE) + [
                    p for p in parameters if p.get("name") != "inviteId"
                ]
            elif path in INSTANCES:
                prefix, parameter = INSTANCES[path]
                path_here = prefix + path
                parameters = [parameter, *parameters]
            else:
                path_here = path
            if parameters:
                operation["parameters"] = parameters
            found[(method, path_here)] = operation
    return found


def route_paths(app: web.Application) -> list[tuple[str, str]]:
    """(method, OpenAPI path) of each of the app's routes, in order."""
    found = []
    for route in app.router.routes():
        method = route.method.lower()
        if method not in METHODS:
            continue
        info = route.resource.get_info() if route.resource else {}
        # A dynamic route's formatter drops each variable's pattern, as
        # OpenAPI paths do: {id:.+} becomes {id}
        path = info.get("formatter") or info.get("path")
        if path is None or path in (DOCUMENT_PATH, DOCS_PATH):
            continue
        found.append((method, path))
    return found


def document(
    app: web.Application,
    public_url: str,
    oauth: bool,
    required: bool = False,
    zcaps: bool = False,
) -> dict:
    """The OpenAPI document for the app's routes.

    With ``oauth`` (OAuth 2.0 clients configured) or ``zcaps`` (a capability
    controller configured), the operations that need authorization when it
    is ``required`` name those schemes; authorization is optional for them
    when it is not required.
    """
    spec = specification()
    known = operations()
    paths: dict = {}
    for method, path in route_paths(app):
        operation = copy.deepcopy(known.get((method, path)) or EXTRA.get((method, path)))
        if operation is None:
            operation = undescribed(app, method, path)
        operation = shortened(operation)
        tag = tag_of(path)
        if tag:
            operation["tags"] = [tag]
        else:
            operation.pop("tags", None)
        schemes = [{SECURITY_SCHEME: []}] if oauth else []
        schemes += [{ZCAP_SCHEME: []}] if zcaps else []
        if schemes and oauth2.protects(method.upper(), path):
            operation["security"] = schemes if required else [*schemes, {}]
        else:
            operation["security"] = []
        paths.setdefault(path, {})[method] = operation
    components = {
        key: value
        for key, value in spec["components"].items()
        if key != "securitySchemes"
    }
    security_schemes = {}
    if zcaps:
        security_schemes[ZCAP_SCHEME] = {
            "type": "http",
            "scheme": "signature",
            "description": "VCALM 2.4: an authorization capability invoked with "
            "an HTTP signature and a Capability-Invocation header. Each "
            "instance's root capability is urn:zcap:root:<instance URL>. "
            "Swagger UI cannot sign requests; use a ZCAP client.",
        }
    if oauth:
        security_schemes[SECURITY_SCHEME] = {
            "type": "oauth2",
            "description": "VCALM 2.4: OAuth 2.0 client credentials. A scope "
            "read:<path> or write:<path> allows reading or writing under the "
            "path, for example write:/issuers/rdfc.",
            "flows": {
                "clientCredentials": {
                    "tokenUrl": public_url + "/oauth2/token",
                    "scopes": {
                        "read:/": "Read anything",
                        "write:/": "Write anything",
                    },
                }
            },
        }
    if security_schemes:
        components["securitySchemes"] = security_schemes
    info = dict(spec["info"])
    info["description"] = (
        f"{info.get('description', '').strip()}\n\nThe operations of this "
        "server: each VCALM operation from the specification's OpenAPI "
        "document, under the instance it belongs to."
    ).strip()
    return {
        "openapi": spec["openapi"],
        "info": info,
        "servers": [{"url": public_url}],
        "tags": [
            {"name": name, "description": description}
            for _, name, description in TAGS
            if description
        ],
        "paths": paths,
        "components": components,
    }


def undescribed(app: web.Application, method: str, path: str) -> dict:
    """An operation for a route nothing else describes: its handler's summary."""
    for route in app.router.routes():
        info = route.resource.get_info() if route.resource else {}
        if (
            route.method.lower() == method
            and (info.get("formatter") or info.get("path")) == path
        ):
            summary = (inspect.getdoc(route.handler) or "").split("\n", 1)[0]
            return {"summary": summary, "responses": {"default": {"description": ""}}}
    return {"responses": {"default": {"description": ""}}}


async def get_document(request: web.Request) -> web.Response:
    """GET /openapi.json: the OpenAPI document of this server."""
    config = http.config(request)
    return web.json_response(
        document(
            request.app,
            config.public_url,
            oauth=bool(oauth2.settings(request).get("clients")),
            required=middleware.required(request),
            zcaps=bool(zcap.settings(request).get("controller")),
        )
    )


def swagger_ui_dir() -> Path | None:
    """The Swagger UI files installed with ACA-Py's aiohttp_apispec."""
    found = importlib.util.find_spec("aiohttp_apispec")
    if found is None or found.origin is None:
        return None
    static = Path(found.origin).parent / "static"
    return static if (static / "swagger-ui-bundle.js").exists() else None


DOCS_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VCALM API</title>
<link rel="stylesheet" href="docs/static/swagger-ui.css">
</head>
<body>
<div id="swagger-ui"></div>
<script src="docs/static/swagger-ui-bundle.js"></script>
<script>
SwaggerUIBundle({url: "openapi.json", dom_id: "#swagger-ui"});
</script>
</body>
</html>
"""


async def get_docs(request: web.Request) -> web.Response:
    """GET /docs: Swagger UI for the OpenAPI document."""
    return web.Response(text=DOCS_PAGE, content_type="text/html")


def register(app: web.Application) -> None:
    """Add the OpenAPI document and, when its files are installed, Swagger UI."""
    app.router.add_get(DOCUMENT_PATH, get_document, allow_head=False)
    static = swagger_ui_dir()
    if static is not None:
        app.router.add_get(DOCS_PATH, get_docs, allow_head=False)
        app.router.add_static(DOCS_PATH + "/static", static)
