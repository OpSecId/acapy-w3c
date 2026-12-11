"""DID Resolution v1.0.

Spec: https://www.w3.org/TR/did-resolution/
Version: W3C Candidate Recommendation Draft, 2026-11-30.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

from ....common.server import public_app
from . import routes

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Decentralized Identifier Resolution (DID Resolution) v1.0",
    "url": "https://www.w3.org/TR/did-resolution/",
    "status": "W3C Candidate Recommendation Draft",
    "date": "2026-11-30",
}


async def setup(context: InjectionContext):
    """Set up DID Resolution v1.0: add its routes to the public server."""
    routes.register(public_app(context))
    LOGGER.info("DID Resolution v1.0 loaded: GET %s", routes.RESOLVE_PATH)
