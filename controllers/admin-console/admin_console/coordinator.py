"""What the console serves as a VCALM coordinator: interactions and callbacks.

Interaction URLs (VCALM v1.0, 3.7 Initiating Interactions): the console
makes an interaction URL for an exchange of the agent's workflow service.
Fetched with ``Accept: application/json`` it gives the exchange's protocols,
read from the agent ("a pass through to a protocols endpoint for an
exchange instance", 3.7.4 Mapping to exchange URLs); any other Accept value
gives an HTML page with directions.

Callbacks (3.6.8 Exchange Step Callbacks): the agent's workflow service
posts to a callback URL of the console once a step has run. The console
keeps the event and reads that workflow's exchanges into its index again.
"""

import asyncio
import html
import secrets
import time
from urllib.parse import quote, unquote, urlsplit

from aiohttp import web

from . import context
from .index import EXCHANGES
from .problems import (
    JSON,
    Problem,
    handler,
    json_response,
    only_keys,
    problem_response,
    read_json,
)

# 3.7.1: "contain an iuv query parameter encoding the interaction URL version
# number, which MUST be 1 when using this version of this API"
IUV = "1"
# Index refreshes in flight, kept so they are not collected before they finish
_REFRESHES: set = set()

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
    return f"{context.settings(request).base_url}/interactions/{interaction_id}?iuv={IUV}"


def exchange_of(request: web.Request, url) -> tuple[str, str, str] | None:
    """The agent's URL and the ids of an exchange URL, or None.

    The agent's public exchange URL is accepted, and the console's page URL
    of the same exchange (``<CONSOLE_PUBLIC_URL>/workflows/{w}/exchanges/{e}``).
    """
    if not isinstance(url, str):
        return None
    settings = context.settings(request)
    for base in (settings.agent_public_url, settings.base_url):
        if url.startswith(base + "/workflows/"):
            parts = urlsplit(url[len(base) :]).path.split("/")
            # /workflows/{localWorkflowId}/exchanges/{localExchangeId}
            if len(parts) == 5 and parts[3] == "exchanges" and parts[2] and parts[4]:
                workflow_id, exchange_id = unquote(parts[2]), unquote(parts[4])
                agent_url = (
                    f"{settings.agent_public_url}/workflows/"
                    f"{quote(workflow_id, safe='')}/exchanges/"
                    f"{quote(exchange_id, safe='')}"
                )
                return agent_url, workflow_id, exchange_id
    return None


def interaction_view(request: web.Request, record: dict) -> dict:
    """An interaction as the page lists it."""
    return {
        "id": record["id"],
        "interactionUrl": interaction_url(request, record["id"]),
        "exchange": record["exchange"],
        "workflowId": record["workflowId"],
        "exchangeId": record["exchangeId"],
        "created": int(record["created"]),
    }


@handler
async def create_interaction(request: web.Request) -> web.Response:
    """Make an interaction URL for an exchange of the agent.

    POST /interactions with ``{"exchange": <exchange URL>}``. VCALM leaves
    how interaction URLs are made to the coordinator.
    """
    body = await read_json(request)
    only_keys(body, {"exchange"}, "the request body")
    found = exchange_of(request, body.get("exchange"))
    if found is None:
        raise Problem("exchange is not the URL of an exchange of the agent")
    exchange, workflow_id, exchange_id = found
    reply = await context.agent(request).vcalm("GET", exchange)
    if reply.status == 404:
        raise Problem("exchange not found", status=404, title="Not Found")
    if not reply.ok:
        raise Problem(
            f"the agent answered {reply.status} for the exchange",
            status=502,
            title="Bad Gateway",
        )
    # 3.7.1: "The interaction URL SHOULD be an HTTPS URL that contains an
    # interaction-specific identifier."
    record = {
        "id": "z" + secrets.token_urlsafe(16),
        "tenant": context.index(request).tenant,
        "exchange": exchange,
        "workflowId": workflow_id,
        "exchangeId": exchange_id,
        "created": time.time(),
    }
    context.storage(request).add_interaction(record)
    url = interaction_url(request, record["id"])
    return json_response({"interactionUrl": url}, 201, {"Location": url})


async def list_interactions(request: web.Request) -> web.Response:
    """GET /interactions: the interaction URLs, newest first."""
    storage = context.storage(request)
    return json_response(
        [
            interaction_view(request, record)
            for record in storage.interactions(context.index(request).tenant)
        ]
    )


def wants_json(request: web.Request) -> bool:
    """Whether the Accept header names application/json."""
    accept = request.headers.get("Accept", "")
    return any(part.split(";")[0].strip().lower() == JSON for part in accept.split(","))


async def protocols(request: web.Request, record: dict) -> web.Response:
    """The exchange's protocols, as the agent gives them."""
    reply = await context.agent(request).vcalm("GET", record["exchange"] + "/protocols")
    data = reply.json()
    if not reply.ok or not isinstance(data, dict):
        return problem_response(
            502, "Bad Gateway", f"the agent answered {reply.status} for the protocols"
        )
    return json_response(data)


@handler
async def get_interaction(request: web.Request) -> web.Response:
    """Get the protocols of an interaction.

    GET /interactions/{interactionId}?iuv=1
    Spec: 3.7.4 Interaction Protocols Response
    https://www.w3.org/TR/vcalm/#interaction-protocols-response
    """
    # OpenAPI startInteraction: the iuv query parameter is required, "1"
    if request.query.getall("iuv", []) != [IUV]:
        raise Problem("the interaction URL needs one iuv query parameter, 1")
    interaction_id = request.match_info["interactionId"]
    record = context.storage(request).interaction(interaction_id)
    if record is None:
        raise Problem("interaction not found", status=404, title="Not Found")
    if not wants_json(request):
        # "When the interaction URL is fetched using any unrecognized Accept
        # header value, a text/html document MUST be returned with directions
        # instructing a human being to use specific software that understands
        # how to process interaction URLs."
        url = interaction_url(request, interaction_id)
        return web.Response(
            text=PAGE.format(url=html.escape(url)), content_type="text/html"
        )
    # "When the interaction URL is fetched using an Accept header value of
    # application/json, a single JSON object containing a protocols map MUST
    # be returned where each key is a protocol identifier and each value is
    # a URL that can be used to initiate the interaction."
    return await protocols(request, record)


@handler
async def interaction_protocols(request: web.Request) -> web.Response:
    """GET /interactions/{id}/protocols: what the interaction URL answers in JSON."""
    record = context.storage(request).interaction(request.match_info["interactionId"])
    if record is None:
        raise Problem("interaction not found", status=404, title="Not Found")
    return await protocols(request, record)


@handler
async def receive_callback(request: web.Request) -> web.Response:
    """Receive an exchange step callback.

    POST /callbacks/{localCallbackId}
    Spec: 3.6.8 Exchange Step Callbacks
    https://www.w3.org/TR/vcalm/#exchange-step-callbacks
    """
    body = await read_json(request)
    only_keys(body, {"event"}, "the callback data")
    event = body.get("event")
    data = event.get("data") if isinstance(event, dict) else None
    # event: "It MUST be an object of the following form: data"; data: "It
    # MUST be an object of the following form: exchangeId"
    if not isinstance(data, dict) or not isinstance(data.get("exchangeId"), str):
        raise Problem("the callback has no event.data.exchangeId")
    context.storage(request).add_callback(request.match_info["localCallbackId"], event)
    found = exchange_of(request, data["exchangeId"])
    if found is not None:
        task = asyncio.get_running_loop().create_task(
            context.index(request).refresh(EXCHANGES, found[1])
        )
        _REFRESHES.add(task)
        task.add_done_callback(_REFRESHES.discard)
    return json_response({})
