"""VC Data Integrity 1.0.

Spec: https://www.w3.org/TR/vc-data-integrity/
Version: W3C Recommendation, 2025-05-15.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Verifiable Credential Data Integrity 1.0",
    "url": "https://www.w3.org/TR/vc-data-integrity/",
    "status": "W3C Recommendation",
    "date": "2025-05-15",
}


async def setup(context: InjectionContext):
    """Set up VC Data Integrity 1.0."""
    LOGGER.info("VC Data Integrity 1.0 loaded: add and verify proof algorithms")
