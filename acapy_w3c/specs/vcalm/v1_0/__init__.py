"""VCALM v1.0.

Spec: https://www.w3.org/TR/vcalm/
Version: W3C Working Draft, 2026-12-07.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

from ....common.server import public_app
from . import routes

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "VCALM v1.0",
    "url": "https://www.w3.org/TR/vcalm/",
    "status": "W3C Working Draft",
    "date": "2026-12-07",
}


async def setup(context: InjectionContext):
    """Set up VCALM v1.0: add its routes to the public server."""
    routes.register(public_app(context))
    LOGGER.info(
        "VCALM v1.0 loaded: issuer, verifier, holder, status, workflow, coordinator"
    )
