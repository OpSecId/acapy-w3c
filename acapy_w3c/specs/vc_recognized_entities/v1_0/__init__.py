"""Recognized Entities v1.0.

Spec: https://www.w3.org/TR/vc-recognized-entities/
Version: W3C Working Draft, 2026-12-09.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Recognized Entities v1.0",
    "url": "https://www.w3.org/TR/vc-recognized-entities/",
    "status": "W3C Working Draft",
    "date": "2026-12-09",
}


async def setup(context: InjectionContext):
    """Set up Recognized Entities v1.0."""
    LOGGER.info("Recognized Entities v1.0 loaded; not implemented yet.")
