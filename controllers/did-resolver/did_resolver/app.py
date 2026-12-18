"""The DID resolver controller: a resolver page in front of a w3c-vc-implementation agent.

The page calls ``/1.0/identifiers/{did}`` on its own origin, and this app
forwards those calls to the agent's DID Resolution HTTP(S) binding, so the
page shows exactly what the agent returns.

Shortcut: ``GET /{did}`` with an Accept header that ranks
``application/did-resolution`` first is forwarded to the agent's
``/1.0/identifiers/{did}``, so it answers exactly as that path does. Any
other Accept gets a 404.

Settings, from the environment:

- ``AGENT_VCALM_URL``: base URL of the agent's public server (its ``vcalm.port``),
  for example ``http://localhost:8080``. Required.
- ``HOST`` and ``PORT``: where this app listens. Defaults ``0.0.0.0`` and
  ``8000``.
- ``RESOLVER_TITLE``, ``RESOLVER_TAGLINE``: name and line shown on the page.
- ``RESOLVER_ACCENT``: brand color as ``#rrggbb``; anything else is ignored.
"""

import base64
import hashlib
import html
import logging
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

import aiohttp
from aiohttp import web
from yarl import URL

LOGGER = logging.getLogger(__name__)

RESOLVE_PREFIX = "/1.0/identifiers/"
RESOLVE_PATH = RESOLVE_PREFIX + "{did:.+}"
SHORTCUT_PATH = "/{did:did:.+}"
DID_RESOLUTION_MEDIA_TYPE = "application/did-resolution"
UI_FILE = Path(__file__).parent / "static" / "index.html"
UI_TEMPLATE = UI_FILE.read_text(encoding="utf-8")

DEFAULT_TITLE = "DID Resolver"
DEFAULT_TAGLINE = "Resolve a DID and inspect the result"
# The page's light-mode accent (index.html --accent)
DEFAULT_ACCENT = "#1d4ed8"
ACCENT = re.compile(r"#[0-9a-fA-F]{6}")
# Response headers passed back from the agent
FORWARDED_HEADERS = ("Content-Type",)
AGENT_TIMEOUT = aiohttp.ClientTimeout(total=30)

# The header mark (index.html .mark), for the tab icon. A favicon gets no
# page CSS, so the color is written in instead of currentColor.
FAVICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none">'
    '<circle cx="16" cy="16" r="14" stroke="{c}" stroke-opacity="0.35" stroke-width="2"/>'
    '<circle cx="16" cy="16" r="9" stroke="{c}" stroke-opacity="0.6" stroke-width="2"/>'
    '<circle cx="16" cy="16" r="4" fill="{c}"/>'
    '<circle cx="26" cy="8" r="2.5" fill="{c}"/>'
    "</svg>"
)

SETTINGS_KEY = web.AppKey("settings", object)
SESSION_KEY = web.AppKey("session", aiohttp.ClientSession)


@dataclass(frozen=True)
class Settings:
    """The app's settings."""

    agent_url: str
    host: str = "0.0.0.0"
    port: int = 8000
    title: str = DEFAULT_TITLE
    tagline: str = DEFAULT_TAGLINE
    accent: str | None = None

    @classmethod
    def from_env(cls, env=os.environ) -> "Settings":
        """Read the settings from environment variables."""
        agent_url = env.get("AGENT_VCALM_URL", "").rstrip("/")
        if not agent_url:
            raise ValueError("AGENT_VCALM_URL is not set")
        return cls(
            agent_url=agent_url,
            host=env.get("HOST", "0.0.0.0"),
            port=int(env.get("PORT", "8000")),
            title=env.get("RESOLVER_TITLE", DEFAULT_TITLE),
            tagline=env.get("RESOLVER_TAGLINE", DEFAULT_TAGLINE),
            accent=accent(env.get("RESOLVER_ACCENT")),
        )


def accent(value: str | None) -> str | None:
    """A #rrggbb color in lower case, or None (logged) for anything else."""
    if not value:
        return None
    if not ACCENT.fullmatch(value):
        LOGGER.warning(
            "RESOLVER_ACCENT %r is not a #rrggbb color; using the default", value
        )
        return None
    return value.lower()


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


def favicon(color: str) -> str:
    """The mark as a data: URL, in the given color."""
    return "data:image/svg+xml," + quote(FAVICON.format(c=color), safe="")


@lru_cache(maxsize=8)
def render_ui(title: str, tagline: str, accent: str | None) -> tuple[str, dict]:
    """The UI page with the brand settings filled in, and its headers."""
    brand = ""
    if accent:
        # Overrides the page's light-dark() accent pair; dark mode gets a
        # lighter version of the brand color, for contrast on the dark greys
        brand = (
            f":root {{ --accent: light-dark({accent}, "
            f"color-mix(in srgb, {accent} 65%, white)); }}"
        )
    page = (
        UI_TEMPLATE.replace("{{title}}", html.escape(title))
        .replace("{{tagline}}", html.escape(tagline))
        .replace("{{favicon}}", favicon(accent or DEFAULT_ACCENT))
        .replace("/*{{brand}}*/", brand)
    )
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": ui_content_security_policy(page, data_images=True),
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }
    return page, headers


async def resolver_ui(request: web.Request) -> web.Response:
    """Serve the resolver page, branded from the settings."""
    settings = request.app[SETTINGS_KEY]
    page, headers = render_ui(settings.title, settings.tagline, settings.accent)
    return web.Response(text=page, headers=headers)


def has_dot_segment(raw_path: str) -> bool:
    """Whether a raw path has a ``.`` or ``..`` segment (encoded or not)."""
    segments = raw_path.split("/")
    return any(
        s.lower() in (".", "..", "%2e", "%2e%2e", ".%2e", "%2e.") for s in segments
    )


def parse_accept(value: str) -> list[str]:
    """Parse an Accept header value into its media ranges, most preferred first.

    Ranges with q=0 are left out. Parameters other than q are ignored. The
    agent's resolver parses Accept the same way.
    """
    ranges = []
    for position, item in enumerate(value.split(",")):
        parts = [p.strip() for p in item.split(";")]
        media_range = parts[0].lower()
        if not media_range:
            continue
        weight = 1.0
        for param in parts[1:]:
            name, _, param_value = param.partition("=")
            if name.strip().lower() == "q":
                try:
                    weight = float(param_value)
                except ValueError:
                    weight = 0.0
        if weight > 0:
            ranges.append((-weight, position, media_range))
    return [media_range for _, _, media_range in sorted(ranges)]


async def resolve(request: web.Request) -> web.Response:
    """GET /1.0/identifiers/{did}: forward to the agent as sent."""
    return await forward(request, request.rel_url.raw_path)


async def resolve_shortcut(request: web.Request) -> web.Response:
    """GET /{did}: forward to the agent's /1.0/identifiers/{did}.

    Only an Accept header ranking ``application/did-resolution`` first
    enables it.
    """
    accept = request.headers.get("Accept", "").strip()
    ranges = parse_accept(accept) if accept else []
    if not ranges or ranges[0] != DID_RESOLUTION_MEDIA_TYPE:
        raise web.HTTPNotFound()
    # The raw path is "/" and the DID as the client encoded it
    return await forward(request, RESOLVE_PREFIX + request.rel_url.raw_path[1:])


async def forward(request: web.Request, raw_path: str) -> web.Response:
    """Forward a resolution request to the agent's path, unchanged.

    The raw path and query go to the agent as sent, so the DID reaches the
    agent's resolver exactly as the client encoded it; the Accept header is
    passed on. The agent's status, Content-Type and body come back as they
    are.
    """
    if has_dot_segment(raw_path):
        raise web.HTTPBadRequest(text="dot segments are not allowed")
    settings = request.app[SETTINGS_KEY]
    url = settings.agent_url + raw_path
    if request.rel_url.raw_query_string:
        url += "?" + request.rel_url.raw_query_string
    headers = {}
    if "Accept" in request.headers:
        headers["Accept"] = request.headers["Accept"]
    session = request.app[SESSION_KEY]
    try:
        async with session.get(
            URL(url, encoded=True),
            headers=headers,
            allow_redirects=False,
            skip_auto_headers=["Accept"],
        ) as response:
            body = await response.read()
            forwarded = {
                name: response.headers[name]
                for name in FORWARDED_HEADERS
                if name in response.headers
            }
            return web.Response(status=response.status, body=body, headers=forwarded)
    except (aiohttp.ClientError, TimeoutError) as error:
        LOGGER.warning("agent at %s unreachable: %s", settings.agent_url, error)
        raise web.HTTPBadGateway(text="the agent did not answer") from error


async def client_session(app: web.Application):
    """One client session for the app's lifetime."""
    app[SESSION_KEY] = aiohttp.ClientSession(timeout=AGENT_TIMEOUT)
    yield
    await app[SESSION_KEY].close()


def build_app(settings: Settings) -> web.Application:
    """The resolver app."""
    app = web.Application()
    app[SETTINGS_KEY] = settings
    app.cleanup_ctx.append(client_session)
    app.add_routes(
        [
            web.get("/", resolver_ui),
            web.get(RESOLVE_PATH, resolve, allow_head=False),
            web.get(SHORTCUT_PATH, resolve_shortcut, allow_head=False),
        ]
    )
    return app


def main() -> None:
    """Run the app with settings from the environment."""
    logging.basicConfig(level=logging.INFO)
    settings = Settings.from_env()
    LOGGER.info(
        "DID resolver for %s on %s:%s", settings.agent_url, settings.host, settings.port
    )
    web.run_app(build_app(settings), host=settings.host, port=settings.port)
