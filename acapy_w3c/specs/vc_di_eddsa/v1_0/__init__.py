"""Data Integrity EdDSA Cryptosuites v1.0.

Spec: https://www.w3.org/TR/vc-di-eddsa/
Version: W3C Recommendation, 2025-05-15.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

from ...vc_data_integrity.v1_0.algorithms import register
from .cryptosuites.ed25519_signature_2020 import Ed25519Signature2020
from .cryptosuites.eddsa_jcs_2022 import EddsaJcs2022
from .cryptosuites.eddsa_rdfc_2022 import EddsaRdfc2022

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Data Integrity EdDSA Cryptosuites v1.0",
    "url": "https://www.w3.org/TR/vc-di-eddsa/",
    "status": "W3C Recommendation",
    "date": "2025-05-15",
}

# 3.1 Instantiate Cryptosuite: the suites, by cryptosuite name, and
# Appendix A Ed25519Signature2020, by its proof type
CRYPTOSUITES = (EddsaRdfc2022(), EddsaJcs2022(), Ed25519Signature2020())
for _suite in CRYPTOSUITES:
    register(_suite)


async def setup(context: InjectionContext):
    """Set up Data Integrity EdDSA Cryptosuites v1.0."""
    LOGGER.info(
        "Data Integrity EdDSA Cryptosuites v1.0 loaded: %s",
        ", ".join(suite.name for suite in CRYPTOSUITES),
    )
