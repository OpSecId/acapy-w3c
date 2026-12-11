import pytest
from acapy_agent.config.injection_context import InjectionContext

import acapy_w3c


async def test_plugin_setup_runs():
    await acapy_w3c.setup(InjectionContext())


@pytest.mark.parametrize("spec", acapy_w3c.SPECS, ids=lambda spec: spec.__name__)
async def test_spec_setup_runs(spec):
    await spec.setup(InjectionContext())


@pytest.mark.parametrize("spec", acapy_w3c.SPECS, ids=lambda spec: spec.__name__)
def test_spec_metadata(spec):
    metadata = spec.CURRENT_VERSION.SPEC
    assert metadata["url"].startswith("https://www.w3.org/TR/")
    assert {"title", "status", "date"} <= metadata.keys()
