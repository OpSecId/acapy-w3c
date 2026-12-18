"""Data Integrity ECDSA Cryptosuites v1.0.

Spec: https://www.w3.org/TR/vc-di-ecdsa/
Version: W3C Recommendation, 2025-05-15.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

from ...vc_data_integrity.v1_0.algorithms import register
from .cryptosuites.ecdsa_jcs_2019 import EcdsaJcs2019
from .cryptosuites.ecdsa_rdfc_2019 import EcdsaRdfc2019
from .cryptosuites.ecdsa_sd_2023 import EcdsaSd2023

LOGGER = logging.getLogger(__name__)

SPEC = {
    "title": "Data Integrity ECDSA Cryptosuites v1.0",
    "url": "https://www.w3.org/TR/vc-di-ecdsa/",
    "status": "W3C Recommendation",
    "date": "2025-05-15",
}

# 3.1 Instantiate Cryptosuite: the suites, by cryptosuite name
CRYPTOSUITES = (EcdsaRdfc2019(), EcdsaJcs2019(), EcdsaSd2023())
for _suite in CRYPTOSUITES:
    register(_suite)


async def setup(context: InjectionContext):
    """Set up Data Integrity ECDSA Cryptosuites v1.0."""
    LOGGER.info(
        "Data Integrity ECDSA Cryptosuites v1.0 loaded: %s",
        ", ".join(suite.name for suite in CRYPTOSUITES),
    )
