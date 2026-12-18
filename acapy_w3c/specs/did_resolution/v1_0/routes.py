"""HTTP(S) binding for DID resolution.

Spec: 9.1 HTTP(S) Binding
https://www.w3.org/TR/did-resolution/#bindings-https
"""

import json

from aiohttp import web

from ....common.server import PROFILE_KEY
from . import models
from .models import ResolutionOptions, ResolutionResult
from .resolver import parse_accept, resolve

# {did:.+} also matches input with "/", so it is answered with INVALID_DID
# rather than a 404 for an unknown path
RESOLVE_PATH = "/1.0/identifiers/{did:.+}"

DID_RESOLUTION_MEDIA_TYPE = "application/did-resolution"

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


def register(app: web.Application):
    """Add the DID Resolution routes to the public server's app."""
    app.add_routes(
        [
            web.get(RESOLVE_PATH, resolve_did, allow_head=False),
        ]
    )
