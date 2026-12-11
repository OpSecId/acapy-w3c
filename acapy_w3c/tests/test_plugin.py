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


def test_vcalm_routes_register():
    from aiohttp import web

    from acapy_w3c.specs.vcalm.v1_0 import routes

    app = web.Application()
    routes.register(app)
    paths = {(r.method, r.resource.canonical) for r in app.router.routes()}
    assert ("POST", "/issuers/{issuerId}/credentials/issue") in paths
    assert ("POST", "/verifiers/{verifierId}/credentials/verify") in paths
    assert ("POST", "/verifiers/{verifierId}/presentations/verify") in paths
