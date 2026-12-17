"""The coordinator: interaction URLs, and the callbacks it receives.

Spec: VCALM v1.0, 3.7 Initiating Interactions and 3.6.8 Exchange Step
Callbacks
https://www.w3.org/TR/vcalm/#initiating-interactions

An interaction URL is made for an exchange of this server's workflow
service (``POST /interactions``, an administration endpoint: VCALM leaves
how interaction URLs are made to the coordinator). Fetching it with
``Accept: application/json`` gives the exchange's protocols ("a pass through
to a protocols endpoint for an exchange instance", 3.7.4 Mapping to exchange
URLs); any other Accept value gives an HTML page with directions.
"""

import html
import secrets
import time
from urllib.parse import unquote, urlsplit

from aiohttp import web

from ...vc_data_model.v2_0.validation import is_url
from . import http
from .http import JSON, BadRequest, handler, json_response
from .services import workflow

INTERACTIONS = "interaction"
CALLBACKS = "callback"
# 3.7.1: "contain an iuv query parameter encoding the interaction URL version
# number, which MUST be 1 when using this version of this API"
IUV = "1"

PAGE = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Continue in your digital wallet</title></head>
<body>
<h1>Continue in your digital wallet</h1>
<p>This link starts an exchange of verifiable credentials. Open it with a
digital wallet or other software that understands VCALM interaction URLs, for
example by scanning a QR code of this address with the wallet:</p>
<p><code>{url}</code></p>
</body>
</html>
"""


def interaction_url(request: web.Request, interaction_id: str) -> str:
    """The interaction URL of an interaction (3.7.1 Example 20 form)."""
    public = http.config(request).public_url
    return f"{public}/interactions/{interaction_id}?iuv={IUV}"


def local_exchange(request: web.Request, url) -> tuple[str, str] | None:
    """The workflow and exchange ids of an exchange URL of this server."""
    if not is_url(url):
        return None
    prefix = workflow.workflows_url(request) + "/"
    if not url.startswith(prefix):
        return None
    parts = urlsplit(url).path.split("/")
    # .../workflows/{localWorkflowId}/exchanges/{localExchangeId}
    if len(parts) < 4 or parts[-2] != "exchanges":
        return None
    return unquote(parts[-3]), unquote(parts[-1])


@handler
async def create_interaction(request: web.Request) -> web.Response:
    """Make an interaction URL for an exchange (administration).

    POST /interactions with ``{"exchange": <exchange URL>}``
    """
    body = await http.read_json(request)
    http.only_keys(body, {"exchange"}, "the request body")
    ids = local_exchange(request, body.get("exchange"))
    if ids is None:
        raise BadRequest("exchange is not the URL of an exchange of this server")
    store = http.store(request)
    workflow_id, exchange_id = ids
    found = await store.get(
        workflow.EXCHANGES, workflow.exchange_key(workflow_id, exchange_id)
    )
    if found is None:
        raise BadRequest("exchange not found", status=404, title="Not Found")
    # 3.7.1: "The interaction URL SHOULD be an HTTPS URL that contains an
    # interaction-specific identifier."
    interaction_id = "z" + secrets.token_urlsafe(16)
    await store.put(
        INTERACTIONS,
        interaction_id,
        {
            "id": interaction_id,
            "workflowId": workflow_id,
            "exchangeId": exchange_id,
            "created": int(time.time()),
        },
    )
    url = interaction_url(request, interaction_id)
    response = json_response({"interactionUrl": url}, 201)
    response.headers["Location"] = url
    return response


def wants_json(request: web.Request) -> bool:
    """Whether the Accept header names application/json."""
    accept = request.headers.get("Accept", "")
    return any(part.split(";")[0].strip().lower() == JSON for part in accept.split(","))


@handler
async def get_interaction(request: web.Request) -> web.Response:
    """Get the protocols of an interaction.

    GET /interactions/{interactionId}?iuv=1
    Spec: 3.7.4 Interaction Protocols Response
    https://www.w3.org/TR/vcalm/#interaction-protocols-response
    """
    # OpenAPI startInteraction: the iuv query parameter is required, "1"
    if request.query.getall("iuv", []) != [IUV]:
        raise BadRequest("the interaction URL needs one iuv query parameter, 1")
    record = await http.store(request).get(
        INTERACTIONS, request.match_info["interactionId"]
    )
    if record is None:
        raise BadRequest("interaction not found", status=404, title="Not Found")
    if not wants_json(request):
        # "When the interaction URL is fetched using any unrecognized Accept
        # header value, a text/html document MUST be returned with directions
        # instructing a human being to use specific software that understands
        # how to process interaction URLs."
        url = interaction_url(request, request.match_info["interactionId"])
        return web.Response(
            text=PAGE.format(url=html.escape(url)), content_type="text/html"
        )
    # "When the interaction URL is fetched using an Accept header value of
    # application/json, a single JSON object containing a protocols map MUST
    # be returned where each key is a protocol identifier and each value is
    # a URL that can be used to initiate the interaction."
    return json_response(protocols_of(request, record))


def protocols_of(request: web.Request, record: dict) -> dict:
    """The protocols response of an interaction (its exchange's protocols)."""
    url = workflow.exchange_url(request, record["workflowId"], record["exchangeId"])
    return {"protocols": workflow.exchange_protocols(url)}


@handler
async def receive_callback(request: web.Request) -> web.Response:
    """Receive an exchange step callback.

    POST /callbacks/{localCallbackId}
    Spec: 3.6.8 Exchange Step Callbacks
    https://www.w3.org/TR/vcalm/#exchange-step-callbacks

    The data is kept under the callback id, for the coordinator to read.
    """
    body = await http.read_json(request)
    http.only_keys(body, {"event"}, "the callback data")
    event = body.get("event")
    data = event.get("data") if isinstance(event, dict) else None
    # event: "It MUST be an object of the following form: data"; data: "It
    # MUST be an object of the following form: exchangeId"
    if not isinstance(data, dict) or not isinstance(data.get("exchangeId"), str):
        raise BadRequest("the callback has no event.data.exchangeId")
    callback_id = request.match_info["localCallbackId"]
    store = http.store(request)
    record = await store.get(CALLBACKS, callback_id) or {"events": []}
    record["events"].append(event)
    await store.put(CALLBACKS, callback_id, record)
    return json_response({})
