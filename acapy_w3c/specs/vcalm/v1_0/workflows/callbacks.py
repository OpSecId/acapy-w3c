"""Exchange step callbacks, sent by the workflow service.

Spec: VCALM v1.0, 3.6.8 Exchange Step Callbacks
https://www.w3.org/TR/vcalm/#exchange-step-callbacks

The workflow service sends a step's callback once the step has run
(``notify``) to the callback URL the step names. Receiving callbacks is a
coordinator's part: see ``controllers/admin-console``.
"""

import asyncio
import logging

import aiohttp
from aiohttp import web

LOGGER = logging.getLogger(__name__)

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
