"""VC Data Integrity 1.0.

Spec: https://www.w3.org/TR/vc-data-integrity/
Version: W3C Recommendation, 2025-05-15.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

from .algorithms import CRYPTOSUITES

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Verifiable Credential Data Integrity 1.0",
    "url": "https://www.w3.org/TR/vc-data-integrity/",
    "status": "W3C Recommendation",
    "date": "2025-05-15",
}


async def setup(context: InjectionContext):
    """Set up VC Data Integrity 1.0.

    Cryptosuite packages register their suites when they are imported, which
    the plugin does before any setup runs, so the list here is complete.
    """
    LOGGER.info(
        "VC Data Integrity 1.0 loaded: %d cryptosuites: %s",
        len(CRYPTOSUITES),
        ", ".join(CRYPTOSUITES) or "none",
    )
