"""HTTP(S) binding for DID resolution.

Spec: 9.1 HTTP(S) Binding
https://www.w3.org/TR/did-resolution/#bindings-https
"""

from aiohttp import web

RESOLVE_PATH = "/1.0/identifiers/{did}"


async def resolve_did(request: web.Request) -> web.Response:
    """Resolve the DID in the request path and return the result.

    Spec: 9.1 HTTP(S) Binding
    https://www.w3.org/TR/did-resolution/#bindings-https
    """
    raise NotImplementedError


def register(app: web.Application):
    """Add the DID Resolution routes to the public server's app."""
    app.add_routes([web.get(RESOLVE_PATH, resolve_did, allow_head=False)])
