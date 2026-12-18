"""VC JOSE COSE v1.0.

Spec: https://www.w3.org/TR/vc-jose-cose/
Version: W3C Recommendation, 2026-10-13.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Securing Verifiable Credentials using JOSE and COSE",
    "url": "https://www.w3.org/TR/vc-jose-cose/",
    "status": "W3C Recommendation",
    "date": "2026-10-13",
}


async def setup(context: InjectionContext):
    """Set up VC JOSE COSE v1.0."""
    LOGGER.info(
        "VC JOSE COSE v1.0 loaded: JOSE, SD-JWT and COSE securing as a library "
        "and the w3c_vc_implementation.specs.vc_jose_cose.cli command; no admin routes."
    )
