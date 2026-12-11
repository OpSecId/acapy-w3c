"""ACA-Py plugin implementing W3C specifications.

Load every spec this plugin implements with ``--plugin acapy_w3c``, or a
single spec with ``--plugin acapy_w3c.specs.<spec>``, for example
``--plugin acapy_w3c.specs.did_resolution``.
"""

import logging

from acapy_agent.config.injection_context import InjectionContext

from .specs import did_resolution

LOGGER = logging.getLogger(__name__)


async def setup(context: InjectionContext):
    """Set up every spec this plugin implements."""
    LOGGER.info("> acapy_w3c plugin setup...")
    await did_resolution.setup(context)
    LOGGER.info("< acapy_w3c plugin setup.")
