"""Data Integrity EdDSA Cryptosuites v1.0.

Spec: https://www.w3.org/TR/vc-di-eddsa/
Version: W3C Recommendation, 2025-05-15.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Data Integrity EdDSA Cryptosuites v1.0",
    "url": "https://www.w3.org/TR/vc-di-eddsa/",
    "status": "W3C Recommendation",
    "date": "2025-05-15",
}


async def setup(context: InjectionContext):
    """Set up Data Integrity EdDSA Cryptosuites v1.0."""
    LOGGER.info("Data Integrity EdDSA Cryptosuites v1.0 loaded; not implemented yet.")
