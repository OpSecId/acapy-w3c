"""VC Data Model v2.0.

Spec: https://www.w3.org/TR/vc-data-model-2.0/
Version: W3C Recommendation, 2025-05-15.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Verifiable Credentials Data Model v2.0",
    "url": "https://www.w3.org/TR/vc-data-model-2.0/",
    "status": "W3C Recommendation",
    "date": "2025-05-15",
}


async def setup(context: InjectionContext):
    """Set up VC Data Model v2.0."""
    LOGGER.info("VC Data Model v2.0 loaded; not implemented yet.")
