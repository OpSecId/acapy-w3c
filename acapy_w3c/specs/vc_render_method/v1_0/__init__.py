"""Rendering Methods v1.0.

Spec: https://www.w3.org/TR/vc-render-method/
Version: W3C Working Draft, 2026-12-01.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Verifiable Credential Rendering Methods v1.0",
    "url": "https://www.w3.org/TR/vc-render-method/",
    "status": "W3C Working Draft",
    "date": "2026-12-01",
}


async def setup(context: InjectionContext):
    """Set up Rendering Methods v1.0."""
    LOGGER.info("Rendering Methods v1.0 loaded; not implemented yet.")
