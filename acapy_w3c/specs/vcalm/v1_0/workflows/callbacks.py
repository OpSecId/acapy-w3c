"""Exchange step callbacks, sent and received.

Spec: VCALM v1.0, 3.6.8 Exchange Step Callbacks
https://www.w3.org/TR/vcalm/#exchange-step-callbacks

The workflow service sends a step's callback once the step has run
(``notify``); the coordinator endpoint ``POST /callbacks/{localCallbackId}``
receives callbacks and keeps their data under the callback id.
"""

import asyncio
import logging

import aiohttp
from aiohttp import web

from .. import http
from ..http import BadRequest, handler, json_response

LOGGER = logging.getLogger(__name__)

CALLBACKS = "callback"
CALLBACK_TIMEOUT = aiohttp.ClientTimeout(total=10)
# Callbacks in flight, kept so they are not collected before they finish
_CALLBACKS: set = set()


def notify(request: web.Request, step: dict, exchange: dict) -> None:
    """Send the step's callback without waiting for it.

    3.6.8: "A workflow service is expected to make callbacks in a way that
    does not block the exchange".
    """
    from .exchanges import exchange_url

    url = (step.get("callback") or {}).get("url")
    if not url:
        return
    data = {
        "event": {
            "data": {
                # exchangeId: "A URL to the exchange state"
                "exchangeId": exchange_url(
                    request, exchange["workflowId"], exchange["id"]
                )
            }
        }
    }
    task = asyncio.get_running_loop().create_task(send_callback(url, data))
    _CALLBACKS.add(task)
    task.add_done_callback(_CALLBACKS.discard)


async def send_callback(url: str, data: dict) -> None:
    """POST callback data; failures are logged, never raised."""
    try:
        async with aiohttp.ClientSession(timeout=CALLBACK_TIMEOUT) as session:
            async with session.post(url, json=data) as response:
                if response.status >= 400:
                    LOGGER.warning("callback %s answered %s", url, response.status)
    except (aiohttp.ClientError, asyncio.TimeoutError) as error:
        LOGGER.warning("callback %s failed: %s", url, error)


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
