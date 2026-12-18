"""ACA-Py plugin implementing W3C specifications.

Load every spec this plugin implements with ``--plugin w3c_vc_implementation``, or a
single spec with ``--plugin w3c_vc_implementation.specs.<spec>``, for example
``--plugin w3c_vc_implementation.specs.did_resolution``.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

from .specs import (
    did_resolution,
    vc_barcodes,
    vc_bitstring_status_list,
    vc_data_integrity,
    vc_data_model,
    vc_di_bbs,
    vc_di_ecdsa,
    vc_di_eddsa,
    vc_di_quantum_resistant,
    vc_forgery_defense,
    vc_jose_cose,
    vc_recognized_entities,
    vc_render_method,
    vcalm,
)

LOGGER = logging.getLogger(__name__)

SPECS = [
    did_resolution,
    vc_data_model,
    vc_data_integrity,
    vc_di_eddsa,
    vc_di_ecdsa,
    vc_di_bbs,
    vc_di_quantum_resistant,
    vc_jose_cose,
    vc_bitstring_status_list,
    vc_recognized_entities,
    vc_render_method,
    vc_barcodes,
    vc_forgery_defense,
    vcalm,
]


async def setup(context: InjectionContext):
    """Set up every spec this plugin implements."""
    LOGGER.info("> w3c_vc_implementation plugin setup...")
    for spec in SPECS:
        await spec.setup(context)
    LOGGER.info("< w3c_vc_implementation plugin setup.")
