from acapy_agent.config.injection_context import InjectionContext

import acapy_w3c
from acapy_w3c.specs import did_resolution


async def test_plugin_setup_runs():
    await acapy_w3c.setup(InjectionContext())


async def test_did_resolution_setup_runs():
    await did_resolution.setup(InjectionContext())
