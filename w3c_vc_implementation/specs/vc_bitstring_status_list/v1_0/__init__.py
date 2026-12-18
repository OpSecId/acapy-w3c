"""Bitstring Status List v1.0.

Spec: https://www.w3.org/TR/vc-bitstring-status-list/
Version: W3C Recommendation, 2025-05-15.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Bitstring Status List v1.0",
    "url": "https://www.w3.org/TR/vc-bitstring-status-list/",
    "status": "W3C Recommendation",
    "date": "2025-05-15",
}


async def setup(context: InjectionContext):
    """Set up Bitstring Status List v1.0."""
    LOGGER.info("Bitstring Status List v1.0 loaded (status service under /statuses).")
