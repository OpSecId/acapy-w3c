"""Dashboard routes.

The dashboard's API is the VCALM API of one implementation, at short paths
(``/credentials/issue``, ``/workflows``, ``/status-lists`` ...) backed by
the instances named in ``dashboard.*``, plus the per-instance paths
(``/issuers/{id}/...``) so each test suite can be pointed at it. Lists of
the implementation's records, the suite configurations and the session
endpoints are the dashboard's own. A browser (``Accept: text/html``) gets
the page for any path; the page then reads the JSON.

Each route has an access level, checked by ``middleware``: ``open`` for
what VCALM lets anyone call (taking part in an exchange, interaction URLs,
status list credentials, DID resolution), else ``read``, ``create`` or
``manage`` (see ``auth``).
"""

import base64
import hashlib
import html
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from aiohttp import web

from ..specs.did_resolution.v1_0 import routes as resolution
from ..specs.vcalm.v1_0 import http
from ..specs.vcalm.v1_0.auth import oauth2
from ..specs.vcalm.v1_0.instances import (
    holder_instances,
    issuer_instances,
    signer_for,
    status_instances,
)
from ..specs.vcalm.v1_0.services import holder, issuer, status, verifier
from ..specs.vcalm.v1_0.services import workflow as workflow_service
from ..specs.vcalm.v1_0.workflows import exchanges as workflow_exchanges
from ..specs.vcalm.v1_0.workflows import interactions
from . import auth, manifest

PAGE_FILE = Path(__file__).parent / "static" / "index.html"
INTERACTION = re.compile(r"/interactions/[^/]+")
DEFAULTS = {"issuer": "status", "verifier": "default", "holder": "default"}
DEFAULT_TITLE = "VCALM Dashboard"
DEFAULT_TAGLINE = "Manage a test suite implementation"
# The header mark (static/index.html .mark), for the tab icon; a favicon
# gets no page CSS, so the color is written in instead of currentColor
FAVICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none">'
    '<rect x="3" y="3" width="26" height="26" rx="7" stroke="{c}" '
    'stroke-opacity="0.35" stroke-width="2"/>'
    '<rect x="8.5" y="8.5" width="15" height="15" rx="4" stroke="{c}" '
    'stroke-opacity="0.6" stroke-width="2"/>'
    '<rect x="13" y="13" width="6" height="6" rx="1.5" fill="{c}"/>'
    "</svg>"
)


# The page's light-mode accent (static/index.html --accent)
DEFAULT_ACCENT = "#1d4ed8"


def favicon(color: str) -> str:
    """The dashboard mark as a data: URL, in the given color."""
    return "data:image/svg+xml," + quote(FAVICON.format(c=color), safe="")


def ui_content_security_policy(html: str, data_images: bool = False) -> str:
    """A policy allowing only the page's own inline script and style, by hash.

    With ``data_images``, ``data:`` images too (the page's inline favicon).
    """

    def hashes(tag: str) -> str:
        blocks = re.findall(rf"<{tag}>(.*?)</{tag}>", html, re.S)
        return " ".join(
            "'sha256-"
            + base64.b64encode(hashlib.sha256(block.encode()).digest()).decode()
            + "'"
            for block in blocks
        )

    images = "img-src data:; " if data_images else ""
    return (
        f"default-src 'none'; script-src {hashes('script')}; "
        f"style-src {hashes('style')}; connect-src 'self'; {images}"
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


def setting(config, name: str) -> str:
    """A dashboard instance setting, with its default."""
    return str((config.dashboard or {}).get(name) or DEFAULTS.get(name, "default"))


def level(name: str, handler):
    """The handler, marked with the access level the middleware checks."""

    async def run(request: web.Request) -> web.Response:
        return await handler(request)

    run.level = name
    run.__name__ = getattr(handler, "__name__", "handler")
    return run


def alias(handler, **instances):
    """Run a VCALM handler with path parameters set to dashboard instances.

    ``alias(issuer.issue_credential, issuerId="issuer")`` runs it as if the
    path named the ``dashboard.issuer`` instance.
    """

    async def run(request: web.Request) -> web.Response:
        config = http.config(request)
        for parameter, name in instances.items():
            request.match_info[parameter] = (
                status.dashboard_status(config)
                if name == "status"
                else setting(config, name)
            )
        return await handler(request)

    run.__name__ = getattr(handler, "__name__", "alias")
    return run


# Lists of the implementation's records


async def list_workflows(request: web.Request) -> web.Response:
    """GET /workflows: the workflows, newest steps first."""
    store = http.store(request)
    found = []
    for workflow in await store.find(workflow_exchanges.WORKFLOWS):
        exchanges = await store.find(
            workflow_exchanges.EXCHANGES, {"workflowId": workflow["id"]}
        )
        found.append(
            {
                "id": workflow["id"],
                "url": workflow_exchanges.workflow_url(request, workflow["id"]),
                "initialStep": workflow.get("initialStep"),
                "steps": list(workflow.get("steps", {})),
                "exchanges": len(exchanges),
            }
        )
    return http.json_response(sorted(found, key=lambda w: w["id"]))


@http.handler
async def list_exchanges(request: web.Request) -> web.Response:
    """GET /workflows/{id}/exchanges: the workflow's exchanges and their state."""
    workflow = await workflow_exchanges.load_workflow(request)
    exchanges = await http.store(request).find(
        workflow_exchanges.EXCHANGES, {"workflowId": workflow["id"]}
    )
    return http.json_response(
        [
            {
                **workflow_exchanges.exchange_state(exchange),
                "url": workflow_exchanges.exchange_url(
                    request, workflow["id"], exchange["id"]
                ),
            }
            for exchange in sorted(exchanges, key=lambda e: e["expires"], reverse=True)
        ]
    )


async def list_interactions(request: web.Request) -> web.Response:
    """GET /interactions: the interaction URLs, newest first."""
    found = await http.store(request).find(interactions.INTERACTIONS)
    return http.json_response(
        [
            {
                **record,
                "interactionUrl": interactions.interaction_url(request, record["id"]),
                "exchange": workflow_exchanges.exchange_url(
                    request, record["workflowId"], record["exchangeId"]
                ),
            }
            for record in sorted(found, key=lambda r: r.get("created", 0), reverse=True)
            if "id" in record
        ]
    )


@http.handler
async def interaction_protocols(request: web.Request) -> web.Response:
    """GET /interactions/{id}/protocols: what the interaction URL answers in JSON."""
    record = await http.store(request).get(
        interactions.INTERACTIONS, request.match_info["interactionId"]
    )
    if record is None:
        raise http.BadRequest("interaction not found", status=404, title="Not Found")
    return http.json_response(interactions.protocols_of(request, record))


async def list_status_lists(request: web.Request) -> web.Response:
    """GET /status-lists: the dashboard status instance's lists."""
    config = http.config(request)
    instance = status_instances(config.statuses).get(status.dashboard_status(config))
    if instance is None:
        return http.json_response([])
    records = await http.store(request).find(status.LISTS, {"statusId": instance.id})
    return http.json_response(
        [
            {
                "id": record["id"],
                "url": status.list_url(request, instance, record),
                "statusPurpose": record["statusPurpose"],
                "indexAllocator": record.get("indexAllocator"),
                "allocated": len(record["allocated"]),
                "set": sum(1 for value in record["statuses"].values() if value),
                "version": record["version"],
                "validFrom": record.get("validFrom"),
            }
            for record in sorted(
                records, key=lambda r: r.get("validFrom", ""), reverse=True
            )
        ]
    )


async def list_credentials(request: web.Request) -> web.Response:
    """GET /credentials: the stored credentials of the dashboard issuer."""
    config = http.config(request)
    records = await http.store(request).find(
        issuer.CREDENTIALS, {"issuer": setting(config, "issuer")}
    )
    return http.json_response(
        [
            {
                "id": record.get("id") or record["verifiableCredential"].get("id"),
                "type": record["verifiableCredential"].get("type"),
                "validFrom": record["verifiableCredential"].get("validFrom"),
                "credentialStatus": record["verifiableCredential"].get(
                    "credentialStatus"
                ),
            }
            for record in records
        ]
    )


async def list_identifiers(request: web.Request) -> web.Response:
    """GET /identifiers: the DIDs of the implementation's instances."""
    config = http.config(request)
    store = http.store(request)
    found = []
    for instance in issuer_instances(config.issuers).values():
        did, signer = await signer_for(store, instance)
        found.append(
            {
                "id": did,
                "role": "issuer",
                "instance": instance.id,
                "dashboard": instance.id == setting(config, "issuer"),
                "verificationMethod": signer.verification_method,
                "cryptosuites": list(instance.cryptosuites),
            }
        )
    for holder_id in sorted(holder_instances(config.holders)):
        did, signer = await holder.signer_for(request, holder_id)
        found.append(
            {
                "id": did,
                "role": "holder",
                "instance": holder_id,
                "dashboard": holder_id == setting(config, "holder"),
                "verificationMethod": signer.verification_method,
            }
        )
    return http.json_response(found)


async def implementation(request: web.Request) -> web.Response:
    """GET /implementation: the endpoints, and each suite's configuration."""
    return http.json_response(await manifest.build(request))


# The page


@lru_cache(maxsize=8)
def render_page(title: str, tagline: str, accent: str | None) -> tuple[str, dict]:
    """The dashboard page with the brand filled in, and its headers."""
    brand = ""
    if accent:
        brand = (
            f":root {{ --accent: light-dark({accent}, "
            f"color-mix(in srgb, {accent} 65%, white)); }}"
        )
    page = (
        PAGE_FILE.read_text(encoding="utf-8")
        .replace("{{title}}", html.escape(title))
        .replace("{{tagline}}", html.escape(tagline))
        .replace("{{favicon}}", favicon(accent or DEFAULT_ACCENT))
        .replace("/*{{brand}}*/", brand)
    )
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": ui_content_security_policy(page, data_images=True),
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }
    return page, headers


def page(request: web.Request) -> web.Response:
    """The dashboard page."""
    config = http.config(request)
    dashboard = config.dashboard or {}
    text, headers = render_page(
        str(dashboard.get("title") or DEFAULT_TITLE),
        str(dashboard.get("tagline") or DEFAULT_TAGLINE),
        config.ui_accent,
    )
    return web.Response(text=text, headers=headers)


def wants_page(request: web.Request) -> bool:
    """A browser navigation: the first Accept media type is text/html."""
    first = request.headers.get("Accept", "").split(",")[0]
    return first.split(";")[0].strip().lower() == "text/html"


@web.middleware
async def middleware(request: web.Request, handler):
    """Serve the page to browsers, and check each route's access level."""
    if (
        request.method == "GET"
        and wants_page(request)
        and not INTERACTION.fullmatch(request.path)
    ):
        return page(request)
    route_handler = getattr(request.match_info.route, "handler", None)
    required = getattr(route_handler, "level", None)
    if required is None:
        return await handler(request)
    try:
        await auth.check(request, required)
    except auth.AuthError as error:
        response = http.json_response(
            {
                "type": http.ABOUT_BLANK,
                "title": "Unauthorized" if error.status == 401 else "Forbidden",
                "detail": error.detail,
                "status": error.status,
            },
            error.status,
        )
        if error.status == 401:
            response.headers["WWW-Authenticate"] = "Bearer"
        return response
    return await handler(request)


ISSUER = "/issuers/{issuerId}"
VERIFIER = "/verifiers/{verifierId}"
HOLDER = "/holders/{holderId}"
STATUS = "/statuses/{statusId}"
WORKFLOW = "/workflows/{localWorkflowId}"
EXCHANGE = WORKFLOW + "/exchanges/{localExchangeId}"


async def root(request: web.Request) -> web.Response:
    """GET /: the page."""
    return page(request)


# (method, path, handler, access level)
ROUTES = [
    ("GET", "/", root, "open"),
    # The page's own API
    ("GET", "/session", auth.get_session, "open"),
    ("POST", "/session", auth.sign_in, "open"),
    ("DELETE", "/session", auth.sign_out, "open"),
    ("POST", "/session/challenge", auth.create_challenge, "open"),
    ("POST", "/session/signature", auth.add_permissions, "open"),
    ("GET", "/implementation", implementation, "read"),
    # Identifiers
    ("GET", "/identifiers", list_identifiers, "read"),
    ("GET", "/identifiers/{did:.+}", resolution.resolve_did, "open"),
    # Interactions (3.7)
    ("GET", "/interactions", list_interactions, "read"),
    ("POST", "/interactions", interactions.create_interaction, "create"),
    ("GET", "/interactions/{interactionId}", interactions.get_interaction, "open"),
    ("GET", "/interactions/{interactionId}/protocols", interaction_protocols, "open"),
    # Workflows and exchanges (3.6)
    ("GET", "/workflows", list_workflows, "read"),
    ("POST", "/workflows", workflow_service.create_workflow, "create"),
    ("GET", WORKFLOW, workflow_service.get_workflow, "read"),
    ("GET", WORKFLOW + "/exchanges", list_exchanges, "read"),
    ("POST", WORKFLOW + "/exchanges", workflow_service.create_exchange, "create"),
    ("GET", EXCHANGE, workflow_service.get_exchange_state, "read"),
    ("POST", EXCHANGE, workflow_service.participate, "open"),
    ("GET", EXCHANGE + "/vpr", workflow_service.get_current_request, "open"),
    ("GET", EXCHANGE + "/request", workflow_service.get_current_request, "open"),
    ("GET", EXCHANGE + "/protocols", workflow_service.get_exchange_protocols, "open"),
    (
        "POST",
        EXCHANGE + "/invite-request/response",
        workflow_service.invite_request_response,
        "open",
    ),
    # Credentials (3.2, 3.3, E.3)
    ("GET", "/credentials", list_credentials, "read"),
    (
        "POST",
        "/credentials/issue",
        alias(issuer.issue_credential, issuerId="issuer"),
        "create",
    ),
    (
        "POST",
        "/credentials/verify",
        alias(verifier.verify_credential, verifierId="verifier"),
        "read",
    ),
    (
        "POST",
        "/credentials/status",
        alias(status.update_status, statusId="status"),
        "manage",
    ),
    (
        "GET",
        "/credentials/{id:.+}",
        alias(issuer.get_credential, issuerId="issuer"),
        "read",
    ),
    (
        "DELETE",
        "/credentials/{id:.+}",
        alias(issuer.delete_credential, issuerId="issuer"),
        "manage",
    ),
    # Presentations (3.3.2, 3.5)
    ("GET", "/presentations", alias(holder.get_presentations, holderId="holder"), "read"),
    (
        "POST",
        "/presentations",
        alias(holder.create_presentation, holderId="holder"),
        "create",
    ),
    (
        "POST",
        "/presentations/verify",
        alias(verifier.verify_presentation, verifierId="verifier"),
        "read",
    ),
    (
        "POST",
        "/challenges",
        alias(verifier.create_challenge, verifierId="verifier"),
        "read",
    ),
    # Status lists (appendix E)
    ("GET", "/status-lists", list_status_lists, "read"),
    (
        "POST",
        "/status-lists",
        alias(status.create_status_list, statusId="status"),
        "create",
    ),
    (
        "GET",
        "/status-lists/{id}",
        alias(status.get_status_list, statusId="status"),
        "open",
    ),
    # Each instance at its own path, as on the public server
    ("GET", ISSUER, issuer.describe_issuer, "read"),
    ("POST", ISSUER + "/credentials/issue", issuer.issue_credential, "create"),
    ("GET", ISSUER + "/credentials/{id:.+}", issuer.get_credential, "read"),
    ("DELETE", ISSUER + "/credentials/{id:.+}", issuer.delete_credential, "manage"),
    ("POST", VERIFIER + "/credentials/verify", verifier.verify_credential, "read"),
    ("POST", VERIFIER + "/presentations/verify", verifier.verify_presentation, "read"),
    ("POST", VERIFIER + "/challenges", verifier.create_challenge, "read"),
    ("POST", HOLDER + "/credentials/derive", holder.derive_credential, "create"),
    ("POST", HOLDER + "/presentations", holder.create_presentation, "create"),
    ("GET", HOLDER + "/presentations", holder.get_presentations, "read"),
    ("GET", HOLDER + "/presentations/{id:.+}", holder.get_presentation, "read"),
    ("DELETE", HOLDER + "/presentations/{id:.+}", holder.delete_presentation, "manage"),
    ("POST", STATUS + "/status-lists", status.create_status_list, "create"),
    ("GET", STATUS + "/status-lists/{id}", status.get_status_list, "open"),
    ("POST", STATUS + "/credentials/status", status.update_status, "manage"),
    # OAuth 2.0 (VCALM 2.4), for the test suites
    ("POST", "/oauth2/token", oauth2.token, "open"),
    ("GET", "/.well-known/oauth-authorization-server", oauth2.metadata, "open"),
]


def register(app: web.Application) -> None:
    """Add the dashboard's routes and middleware to its app."""
    app.middlewares.append(middleware)
    app.add_routes(
        [
            web.route(method, path, level(access, handler))
            for method, path, handler, access in ROUTES
        ]
    )
