"""The authorization check on the VCALM endpoints.

Spec: VCALM v1.0, 2.4 Authorization. A request to an endpoint a coordinator
or administrator calls (see ``oauth2.protects``) is authorized with an OAuth
2.0 Bearer token (``oauth2.py``) or a capability invocation (``zcap.py``),
whichever is configured. The check applies when ``oauth2.required`` or
``zcap.required`` is set; endpoints anyone may call stay open.
"""

from aiohttp import web

from .. import http
from . import oauth2, zcap


def required(request: web.Request) -> bool:
    """Whether the configuration requires authorization."""
    return bool(oauth2.settings(request).get("required")) or bool(
        zcap.settings(request).get("required")
    )


def unauthorized(request: web.Request) -> web.Response:
    """401 for a request without authorization, naming the accepted schemes."""
    schemes = []
    if oauth2.settings(request).get("clients"):
        schemes.append("Bearer")
    if zcap.settings(request).get("controller"):
        schemes.append(
            'Signature headers="(key-id) (created) (expires) '
            '(request-target) host capability-invocation"'
        )
    response = http.json_response(
        {
            "type": http.ABOUT_BLANK,
            "title": "Unauthorized",
            "detail": "a Bearer token or a capability invocation is required",
            "status": 401,
        },
        401,
    )
    # RFC 6750 3.1: a request without authentication information gets no
    # error code
    response.headers["WWW-Authenticate"] = ", ".join(schemes) or "Bearer"
    return response


def zcap_error(error: zcap.NotAuthorized) -> web.Response:
    """The response to a capability invocation that is not authorized."""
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
        response.headers["WWW-Authenticate"] = "Signature"
    return response


@web.middleware
async def middleware(request: web.Request, handler):
    """Require authorization where the configuration asks for it."""
    if not required(request) or not oauth2.needs_token(request):
        return await handler(request)
    header = request.headers.get("Authorization", "")
    scheme = header.split(" ", 1)[0].lower()
    if scheme == "bearer" and oauth2.settings(request).get("clients"):
        error = await oauth2.check_token(request)
        return error or await handler(request)
    if scheme == "signature" and zcap.settings(request).get("controller"):
        try:
            await zcap.check(request)
        except zcap.NotAuthorized as error:
            return zcap_error(error)
        return await handler(request)
    return unauthorized(request)
