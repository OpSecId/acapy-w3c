import copy

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from vcalm_instances import provision

from w3c_vc_implementation.specs.vcalm.v1_0 import routes

CREDENTIAL = {
    "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://www.w3.org/ns/credentials/examples/v2",
    ],
    "type": ["VerifiableCredential", "ExampleCredential"],
    "credentialSubject": {"id": "did:example:subject", "name": "Alice"},
}


@pytest.fixture
async def client():
    app = web.Application()
    routes.register(app)
    await provision(app)
    async with TestClient(TestServer(app)) as client:
        yield client


async def issuer_did(client, instance):
    response = await client.get(f"/issuers/{instance}")
    return (await response.json())["issuer"]


async def issue(client, instance="rdfc", **extra):
    credential = copy.deepcopy(CREDENTIAL)
    credential["issuer"] = await issuer_did(client, instance)
    credential.update(extra)
    return await client.post(
        f"/issuers/{instance}/credentials/issue", json={"credential": credential}
    )


@pytest.mark.parametrize(
    "instance, proofs", [("rdfc", 1), ("jcs", 1), ("multi", 2), ("ed25519-2020", 1)]
)
async def test_issue_and_verify(client, instance, proofs):
    response = await issue(client, instance)
    assert response.status == 201
    assert response.content_type == "application/json"
    vc = (await response.json())["verifiableCredential"]
    found = vc["proof"] if isinstance(vc["proof"], list) else [vc["proof"]]
    assert len(found) == proofs
    response = await client.post(
        "/verifiers/default/credentials/verify",
        json={"verifiableCredential": vc, "options": {"returnResults": True}},
    )
    body = await response.json()
    assert response.status == 200, body
    assert body["verified"] is True
    vc["credentialSubject"]["name"] = "Mallory"
    response = await client.post(
        "/verifiers/default/credentials/verify", json={"verifiableCredential": vc}
    )
    assert response.status == 400
    assert (await response.json())["verified"] is False


async def test_issue_refusals(client):
    credential = copy.deepcopy(CREDENTIAL)
    credential["issuer"] = "did:example:someone-else"
    response = await client.post(
        "/issuers/rdfc/credentials/issue", json={"credential": credential}
    )
    assert response.status == 400
    response = await issue(client, credentialSubject={})
    assert response.status == 400
    response = await client.post("/issuers/rdfc/credentials/issue", json={})
    assert response.status == 400
    credential["issuer"] = await issuer_did(client, "rdfc")
    response = await client.post(
        "/issuers/rdfc/credentials/issue",
        json={"credential": credential, "options": {"unknown": True}},
    )
    assert response.status == 400
    response = await client.post(
        "/issuers/rdfc/credentials/issue",
        data="{not json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status == 400
    response = await client.post("/issuers/none/credentials/issue", json={})
    assert response.status == 404


async def test_get_and_delete_credential(client):
    response = await issue(client, id="urn:uuid:3f1c1d8e-0000-4000-8000-000000000001")
    assert response.status == 201
    path = "/issuers/rdfc/credentials/urn:uuid:3f1c1d8e-0000-4000-8000-000000000001"
    response = await client.get(path)
    assert response.status == 200
    assert (await response.json())["verifiableCredential"]["proof"]
    assert (await client.delete(path)).status == 202
    assert (await client.get(path)).status == 404


async def test_challenges_and_presentations(client):
    response = await client.post("/verifiers/default/challenges")
    assert response.status == 200
    assert (await response.json())["challenge"]
    response = await client.post(
        "/verifiers/default/presentations/verify",
        json={"verifiablePresentation": {"type": ["NonconformingDocument"]}},
    )
    assert response.status == 400
    response = await client.post(
        "/verifiers/default/presentations/verify",
        json={"verifiablePresentation": {}, "options": {"unknown": 1}},
    )
    assert response.status == 400


async def test_without_instances_every_service_is_not_found():
    app = web.Application()
    routes.register(app)
    async with TestClient(TestServer(app)) as client:
        for method, path in [
            ("GET", "/issuers/rdfc"),
            ("POST", "/issuers/rdfc/credentials/issue"),
            ("POST", "/verifiers/default/credentials/verify"),
            ("POST", "/verifiers/default/challenges"),
            ("POST", "/holders/default/presentations"),
            ("POST", "/statuses/default/status-lists"),
            ("POST", "/workflows"),
            ("GET", "/workflows/w1"),
        ]:
            response = await client.request(method, path, json={})
            assert response.status == 404, (method, path, await response.text())
            assert "no " in (await response.json())["detail"]


def test_former_instance_settings_are_ignored_with_a_warning(caplog):
    from acapy_agent.config.settings import Settings

    from w3c_vc_implementation.common import config

    config.WARNED.clear()
    settings = Settings(
        {"plugin_config": {"w3c-vc-implementation": {"issuers": [{"id": "rdfc"}]}}}
    )
    config.Config.from_settings(settings)
    config.Config.from_settings(settings)
    warnings = [r for r in caplog.records if "no longer read" in r.getMessage()]
    assert len(warnings) == 1 and "issuers" in warnings[0].getMessage()
