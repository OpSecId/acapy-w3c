"""Verifiable Credentials Data Model v2.0.

Spec: https://www.w3.org/TR/vc-data-model-2.0/

Load this spec on its own with ``--plugin w3c_vc_implementation.specs.vc_data_model``.
"""

from acapy_agent.config.injection_context import InjectionContext

from . import v2_0

CURRENT_VERSION = v2_0


async def setup(context: InjectionContext):
    """Set up the current version of VC Data Model v2.0."""
    await CURRENT_VERSION.setup(context)
