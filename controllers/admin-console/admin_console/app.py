"""The admin console: a VCALM coordinator for a w3c-vc-implementation agent.

An ACA-Py controller, not a plugin. It serves:

- the console page and its API (``pages``), behind did:key sign-in
  (``auth``);
- interaction URLs and callback URLs (``coordinator``), the coordinator's
  part of VCALM;
- the test suites' configuration for the agent (``manifest``).

It keeps an index of the agent's records (``index``), read from the
agent's admin list endpoints. The agent's VCALM API is called as the
console's root controller or with its own token; test suites, wallets
and verifiers call the agent directly. Settings: see ``settings``.
"""

import asyncio
import base64
import contextlib
import hashlib
import html
import logging
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

import aiohttp
from aiohttp import web

from . import auth, context, coordinator, manifest, pages
from .agent import TIMEOUT, Agent
from .index import Index
from .problems import json_response, problem_response
from .settings import Settings
from .storage import Storage
from .zcap import RootController

LOGGER = logging.getLogger(__name__)

PAGE_FILE = Path(__file__).parent / "static" / "index.html"
INTERACTION = re.compile(r"/interactions/[^/]+")
# The page's light-mode accent (static/index.html --accent)
DEFAULT_ACCENT = "#1d4ed8"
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


def favicon(color: str) -> str:
    """The console mark as a data: URL, in the given color."""
    return "data:image/svg+xml," + quote(FAVICON.format(c=color), safe="")


def ui_content_security_policy(page: str) -> str:
    """A policy allowing only the page's own inline script and style, by hash.

    ``data:`` images are allowed for the page's inline favicon.
    """

    def hashes(tag: str) -> str:
        blocks = re.findall(rf"<{tag}>(.*?)</{tag}>", page, re.S)
        return " ".join(
            "'sha256-"
            + base64.b64encode(hashlib.sha256(block.encode()).digest()).decode()
            + "'"
            for block in blocks
        )

    return (
        f"default-src 'none'; script-src {hashes('script')}; "
        f"style-src {hashes('style')}; connect-src 'self'; img-src data:; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


@lru_cache(maxsize=8)
def render_page(title: str, tagline: str, accent: str | None) -> tuple[str, dict]:
    """The console page with the brand filled in, and its headers."""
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
        "Content-Security-Policy": ui_content_security_policy(page),
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }
    return page, headers


def page(request: web.Request) -> web.Response:
    """The console page."""
    settings = context.settings(request)
    text, headers = render_page(settings.title, settings.tagline, settings.accent)
    return web.Response(text=text, headers=headers)


def wants_page(request: web.Request) -> bool:
    """A browser navigation: the first Accept media type is text/html."""
    first = request.headers.get("Accept", "").split(",")[0]
    return first.split(";")[0].strip().lower() == "text/html"


def level(name: str, handler):
    """The handler, marked with the access level the middleware checks."""

    async def run(request: web.Request) -> web.Response:
        return await handler(request)

    run.level = name
    run.__name__ = getattr(handler, "__name__", "handler")
    return run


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
    if required is not None:
        try:
            auth.check(request, required)
        except auth.AuthError as error:
            return problem_response(
                error.status,
                "Unauthorized" if error.status == 401 else "Forbidden",
                error.detail,
            )
    return await handler(request)


async def root(request: web.Request) -> web.Response:
    """GET /: the page."""
    return page(request)


async def implementation(request: web.Request) -> web.Response:
    """GET /implementation: the agent's endpoints, and each suite's configuration.

    Open: without a session it is the public view (``manifest.build``).
    """
    return json_response(manifest.build(request, public=auth.session_of(request) is None))


WORKFLOW = "/workflows/{localWorkflowId}"
EXCHANGE = WORKFLOW + "/exchanges/{localExchangeId}"

# (method, path, handler, access level)
ROUTES = [
    ("GET", "/", root, "open"),
    # The page's session
    ("GET", "/session", auth.get_session, "open"),
    ("POST", "/session", auth.sign_in, "open"),
    ("DELETE", "/session", auth.sign_out, "open"),
    ("POST", "/session/challenge", auth.create_challenge, "open"),
    ("POST", "/session/signature", auth.add_permissions, "open"),
    ("GET", "/implementation", implementation, "open"),
    # Coordinator (VCALM 3.7, 3.6.8)
    ("GET", "/interactions", coordinator.list_interactions, "read"),
    ("POST", "/interactions", coordinator.create_interaction, "create"),
    ("GET", "/interactions/{interactionId}", coordinator.get_interaction, "open"),
    (
        "GET",
        "/interactions/{interactionId}/protocols",
        coordinator.interaction_protocols,
        "open",
    ),
    ("POST", "/callbacks/{localCallbackId}", coordinator.receive_callback, "open"),
    # Identifiers
    ("GET", "/identifiers", pages.list_identifiers, "read"),
    ("GET", "/identifiers/{did:.+}", pages.resolve_did, "open"),
    # Workflows and exchanges (3.6)
    ("GET", "/workflows", pages.list_workflows, "read"),
    ("POST", "/workflows", pages.create_workflow, "create"),
    ("GET", WORKFLOW, pages.get_workflow, "read"),
    ("GET", WORKFLOW + "/exchanges", pages.list_exchanges, "read"),
    ("POST", WORKFLOW + "/exchanges", pages.create_exchange, "create"),
    ("GET", EXCHANGE, pages.get_exchange, "read"),
    ("GET", EXCHANGE + "/vpr", pages.get_exchange_request, "read"),
    ("GET", EXCHANGE + "/protocols", pages.get_exchange_protocols, "read"),
    # Credentials (3.2, 3.3, E.3)
    ("GET", "/credentials", pages.list_credentials, "read"),
    ("POST", "/credentials/issue", pages.issue_credential, "create"),
    ("POST", "/credentials/verify", pages.verify_credential, "read"),
    ("POST", "/credentials/status", pages.update_status, "manage"),
    ("GET", "/credentials/{id:.+}", pages.get_credential, "read"),
    ("DELETE", "/credentials/{id:.+}", pages.delete_credential, "manage"),
    # Presentations (3.3.2, 3.5)
    ("GET", "/presentations", pages.list_presentations, "read"),
    ("POST", "/presentations", pages.create_presentation, "create"),
    ("POST", "/presentations/verify", pages.verify_presentation, "read"),
    # Status lists (appendix E)
    ("GET", "/status-lists", pages.list_status_lists, "read"),
    ("POST", "/status-lists", pages.create_status_list, "create"),
    ("GET", "/status-lists/{statusListId}", pages.get_status_list, "open"),
]


async def resources(app: web.Application):
    """Storage, the agent client and the index sync, for the app's lifetime."""
    settings = app[context.SETTINGS_KEY]
    storage = Storage(settings.db_path)
    session = aiohttp.ClientSession(timeout=TIMEOUT)
    agent = Agent(settings, session)
    app[context.STORAGE_KEY] = storage
    app[context.AGENT_KEY] = agent
    app[context.INDEX_KEY] = Index(agent, storage)
    sync = None
    if settings.sync_seconds > 0:
        sync = asyncio.get_running_loop().create_task(
            app[context.INDEX_KEY].run(settings.sync_seconds)
        )
    yield
    if sync is not None:
        sync.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await sync
    await session.close()
    storage.close()


def build_app(settings: Settings) -> web.Application:
    """The console app."""
    app = web.Application(middlewares=[middleware])
    app[context.SETTINGS_KEY] = settings
    app.cleanup_ctx.append(resources)
    app.add_routes(
        [
            web.route(method, path, level(access, handler))
            if method != "GET"
            else web.get(path, level(access, handler), allow_head=False)
            for method, path, handler, access in ROUTES
        ]
    )
    return app


def main() -> None:
    """Run the console with settings from the environment."""
    logging.basicConfig(level=logging.INFO)
    settings = Settings.from_env()
    LOGGER.info(
        "admin console for %s on %s:%s (%s)",
        settings.agent_url,
        settings.host,
        settings.port,
        settings.base_url,
    )
    if settings.root_seed:
        LOGGER.info(
            "root controller %s (set it as the agent's zcap.controller)",
            RootController(settings.root_seed).did,
        )
    web.run_app(build_app(settings), host=settings.host, port=settings.port)
