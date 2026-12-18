"""Verifiable Credential Rendering Methods v1.0.

Spec: https://www.w3.org/TR/vc-render-method/

Load this spec on its own with ``--plugin w3c_vc_implementation.specs.vc_render_method``.
"""

from acapy_agent.config.injection_context import InjectionContext

from . import v1_0

CURRENT_VERSION = v1_0


async def setup(context: InjectionContext):
    """Set up the current version of Rendering Methods v1.0."""
    await CURRENT_VERSION.setup(context)
