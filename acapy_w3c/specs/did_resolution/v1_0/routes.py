"""HTTP(S) binding for DID resolution.

Spec: 9.1 HTTP(S) Binding
https://www.w3.org/TR/did-resolution/#bindings-https
"""

import base64
import hashlib
import html
import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from aiohttp import web

from ....common.config import Config
from ....common.server import CONFIG_KEY, PROFILE_KEY
from . import models
from .models import ResolutionOptions, ResolutionResult
from .resolver import parse_accept, resolve

# {did:.+} also matches input with "/", so it is answered with INVALID_DID
# rather than a 404 for an unknown path
RESOLVE_PATH = "/1.0/identifiers/{did:.+}"

DID_RESOLUTION_MEDIA_TYPE = "application/did-resolution"

# A small resolver UI at the root of the public server. It calls RESOLVE_PATH
# from the browser, so it shows exactly what the HTTP(S) binding returns.
UI_PATH = "/"

# Shortcut: GET /{did} with Accept: application/did-resolution resolves the
# DID exactly as RESOLVE_PATH does. Any other Accept gets a 404.
SHORTCUT_PATH = "/{did:did:.+}"
UI_FILE = Path(__file__).parent / "static" / "index.html"

# 9.1 (5): error type -> HTTP status code. A type not in the table gets 500.
ERROR_STATUS_CODES = {
    models.INVALID_DID: 400,
    models.INVALID_DID_URL: 400,
    models.INVALID_OPTIONS: 400,
    models.NOT_FOUND: 404,
    models.REPRESENTATION_NOT_SUPPORTED: 406,
    models.INVALID_DID_DOCUMENT: 500,
    models.METHOD_NOT_SUPPORTED: 501,
    models.FEATURE_NOT_SUPPORTED: 501,
    models.INTERNAL_ERROR: 500,
}


async def resolve_did(request: web.Request) -> web.Response:
    """Resolve the DID in the request path and return the result.

    The Accept header selects the response: ``application/did-resolution``
    (or no Accept header) returns the whole DID resolution result; any other
    value is passed on as the ``accept`` resolution option and only the DID
    document is returned. Query parameters are the other resolution options.

    Spec: 9.1 HTTP(S) Binding
    https://www.w3.org/TR/did-resolution/#bindings-https
    """
    # 9.1 (4): the DID may be URL-encoded; aiohttp decodes the path segment
    did = request.match_info["did"]
    options = dict(request.query)
    accept = request.headers.get("Accept", "").strip()
    wants_result = wants_resolution_result(accept)
    if not wants_result:
        options["accept"] = accept

    try:
        resolution_options = ResolutionOptions.model_validate(options)
    except ValueError as error:
        result = ResolutionResult.failure(models.INVALID_OPTIONS, str(error))
    else:
        result = await resolve(
            did, resolution_options, profile=request.app.get(PROFILE_KEY)
        )

    if result.error is not None:
        # 9.1 (5): the status code corresponds to the error type
        status = ERROR_STATUS_CODES.get(result.error.name, 500)
        return json_response(result.to_json(), status, DID_RESOLUTION_MEDIA_TYPE)

    # 9.1 (6): a deactivated DID gets 410, whatever the representation
    deactivated = result.did_document_metadata.deactivated is True

    if wants_result or result.did_document is None:
        # 9.1 (7), (8): 200 and the DID resolution result
        return json_response(
            result.to_json(), 410 if deactivated else 200, DID_RESOLUTION_MEDIA_TYPE
        )

    # 9.1 (9)-(12): 200, Content-Type is contentType, body is the DID document
    return json_response(
        result.did_document,
        410 if deactivated else 200,
        result.did_resolution_metadata.content_type,
    )


async def resolve_did_shortcut(request: web.Request) -> web.Response:
    """Resolve ``GET /{did}`` when the client asks for a DID resolution result.

    Only an Accept header ranking ``application/did-resolution`` first
    enables it; the request is then handled by ``resolve_did``, so status
    codes, headers and body are the same as for ``/1.0/identifiers/{did}``.
    """
    accept = request.headers.get("Accept", "").strip()
    ranges = parse_accept(accept) if accept else []
    if not ranges or ranges[0] != DID_RESOLUTION_MEDIA_TYPE:
        raise web.HTTPNotFound()
    return await resolve_did(request)


def wants_resolution_result(accept: str) -> bool:
    """Whether the Accept header asks for the whole DID resolution result.

    True for no Accept header, a wildcard, or application/did-resolution
    ranked above every other media range.
    """
    ranges = parse_accept(accept) if accept else []
    if not ranges:
        return True
    return ranges[0] in (DID_RESOLUTION_MEDIA_TYPE, "*/*", "application/*")


def json_response(body: dict, status: int, content_type: str) -> web.Response:
    """A JSON body with the given status and media type, without a charset."""
    return web.Response(
        body=json.dumps(body).encode(),
        status=status,
        headers={"Content-Type": content_type},
    )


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


UI_TEMPLATE = UI_FILE.read_text(encoding="utf-8")
DEFAULT_CONFIG = Config(host="", port=0)


# The page's light-mode accent (index.html --accent)
DEFAULT_ACCENT = "#1d4ed8"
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
    """Serve the resolver UI page, branded from the plugin configuration."""
    config = request.app.get(CONFIG_KEY) or DEFAULT_CONFIG
    page, headers = render_ui(config.ui_title, config.ui_tagline, config.ui_accent)
    return web.Response(text=page, headers=headers)


def register(app: web.Application):
    """Add the DID Resolution routes to the public server's app."""
    app.add_routes(
        [
            web.get(RESOLVE_PATH, resolve_did, allow_head=False),
            web.get(UI_PATH, resolver_ui),
            web.get(SHORTCUT_PATH, resolve_did_shortcut, allow_head=False),
        ]
    )
