"""VC Barcodes v1.0.

Spec: https://www.w3.org/TR/vc-barcodes/
Version: W3C Working Draft, 2026-11-30.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Verifiable Credential Barcodes v1.0",
    "url": "https://www.w3.org/TR/vc-barcodes/",
    "status": "W3C Working Draft",
    "date": "2026-11-30",
}


async def setup(context: InjectionContext):
    """Set up VC Barcodes v1.0."""
    LOGGER.info("VC Barcodes v1.0 loaded; not implemented yet.")
