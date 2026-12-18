"""Tests for the VCALM list endpoints on ACA-Py's admin API."""

import pytest
from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.utils.testing import create_test_profile
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp_apispec import setup_aiohttp_apispec, validation_middleware

from w3c_vc_implementation import routes
from w3c_vc_implementation.common.store import Store
from w3c_vc_implementation.specs.vcalm.v1_0.instances import DEFAULT_INDEX_ALLOCATOR
from w3c_vc_implementation.specs.vcalm.v1_0.services import issuer, status
from w3c_vc_implementation.specs.vcalm.v1_0.workflows import exchanges

PUBLIC = "https://vcalm.example"
API_KEY = "test-admin-key"


async def make_profile(**plugin):
    """An Askar profile whose settings name the public URL and an admin key."""
    return await create_test_profile(
        settings={
            "wallet.type": "askar",
            "auto_provision": True,
            "wallet.key": "5BngFuBpS4wjFfVFCtPqoix3ZXG2XR8XJ7qosUzMak7R",
            "wallet.key_derivation_method": "RAW",
            "admin.admin_api_key": API_KEY,
            "plugin_config": {
                "w3c-vc-implementation": {"vcalm": {"public_url": PUBLIC}, **plugin}
            },
        }
    )


async def open_client(profile) -> TestClient:
    """An admin app for one profile, set up as ACA-Py's admin server is."""

    @web.middleware
    async def context(request, handler):
        request["context"] = AdminRequestContext(profile)
        return await handler(request)

    app = web.Application(middlewares=[context, validation_middleware])
    await routes.register(app)
    setup_aiohttp_apispec(app=app, title="test", version="v1", swagger_path="/api/doc")
    client = TestClient(TestServer(app))
    await client.start_server()
    # ACA-Py post-processes routes once the admin server has started
    routes.post_process_routes(app)
    return client


@pytest.fixture
async def profile():
    return await make_profile()


@pytest.fixture
async def client(profile):
    client = await open_client(profile)
    yield client
    await client.close()


async def get(client, path, **params):
    response = await client.get(
        "/w3c/vcalm" + path, params=params, headers={"x-api-key": API_KEY}
    )
    assert response.status == 200, await response.text()
    return (await response.json())["results"]


async def add_workflow(store, workflow_id, exchange_ids=()):
    await store.put(
        exchanges.WORKFLOWS,
        workflow_id,
        {"id": workflow_id, "initialStep": "start", "steps": {"start": {}}},
    )
    for index, exchange_id in enumerate(exchange_ids):
        await store.put(
            exchanges.EXCHANGES,
            exchanges.exchange_key(workflow_id, exchange_id),
            {
                "id": exchange_id,
                "workflowId": workflow_id,
                "sequence": 0,
                "expires": f"2030-01-0{index + 1}T00:00:00Z",
                "step": "start",
                "state": "pending",
                "variables": {"secret": "kept"},
                "encryptionKey": {"kty": "EC", "d": "private"},
            },
            {"workflowId": workflow_id},
        )


async def test_needs_the_admin_key(client):
    response = await client.get("/w3c/vcalm/workflows")
    assert response.status == 401


async def test_lists_workflows_with_their_public_urls(client, profile):
    store = Store(profile)
    await add_workflow(store, "b")
    await add_workflow(store, "a")
    assert await get(client, "/workflows") == [
        {
            "id": "a",
            "url": f"{PUBLIC}/workflows/a",
            "initialStep": "start",
            "steps": ["start"],
        },
        {
            "id": "b",
            "url": f"{PUBLIC}/workflows/b",
            "initialStep": "start",
            "steps": ["start"],
        },
    ]


async def test_lists_pages(client, profile):
    store = Store(profile)
    for workflow_id in "abcde":
        await add_workflow(store, workflow_id)
    found = await get(client, "/workflows", limit=2, offset=1)
    assert [w["id"] for w in found] == ["b", "c"]


async def test_page_limits_are_checked(client):
    response = await client.get(
        "/w3c/vcalm/workflows", params={"limit": 0}, headers={"x-api-key": API_KEY}
    )
    assert response.status == 422


async def test_lists_exchanges_without_keys_or_variables(client, profile):
    await add_workflow(Store(profile), "w", ["x1", "x2"])
    found = await get(client, "/workflows/w/exchanges")
    assert [e["id"] for e in found] == ["x2", "x1"]
    assert found[0] == {
        "id": "x2",
        "step": "start",
        "state": "pending",
        "sequence": 0,
        "expires": "2030-01-02T00:00:00Z",
        "url": f"{PUBLIC}/workflows/w/exchanges/x2",
    }


async def test_exchanges_of_an_unknown_workflow(client):
    response = await client.get(
        "/w3c/vcalm/workflows/none/exchanges", headers={"x-api-key": API_KEY}
    )
    assert response.status == 404


async def test_lists_credentials_by_issuer(client, profile):
    store = Store(profile)
    for name, issuer_id in (("urn:c1", "rdfc"), ("urn:c2", "jcs")):
        await store.put(
            issuer.CREDENTIALS,
            name,
            {
                "id": name,
                "issuer": issuer_id,
                "verifiableCredential": {
                    "id": name,
                    "type": ["VerifiableCredential"],
                    "credentialSubject": {"name": "not listed"},
                },
            },
            {"issuer": issuer_id},
        )
    assert [c["id"] for c in await get(client, "/credentials")] == ["urn:c2", "urn:c1"]
    assert await get(client, "/credentials", issuerId="rdfc") == [
        {
            "id": "urn:c1",
            "issuerId": "rdfc",
            "type": ["VerifiableCredential"],
            "validFrom": None,
        }
    ]


async def test_lists_status_lists_by_instance(client, profile):
    store = Store(profile)
    for status_id in ("one", "two"):
        await store.put(
            status.LISTS,
            f"{status_id}/l",
            {
                "id": "l",
                "statusId": status_id,
                "statusPurpose": "revocation",
                "statuses": {"3": 1},
                "allocated": [3, 4],
                "version": 2,
                "validFrom": "2026-12-01T00:00:00Z",
                "url": f"{PUBLIC}/statuses/{status_id}/status-lists/l",
            },
            {"statusId": status_id},
        )
    assert await get(client, "/status-lists", statusId="two") == [
        {
            "id": "l",
            "statusId": "two",
            "url": f"{PUBLIC}/statuses/two/status-lists/l",
            "statusPurpose": "revocation",
            "allocated": 2,
            "version": 2,
            "validFrom": "2026-12-01T00:00:00Z",
        }
    ]
    assert len(await get(client, "/status-lists")) == 2


async def test_lists_instance_identifiers(client):
    found = await get(client, "/identifiers")
    assert [entry["role"] for entry in found][-2:] == ["status", "holder"]
    for entry in found:
        assert entry["id"].startswith("did:key:z")
        if entry["role"] != "status":
            assert entry["verificationMethod"].startswith(entry["id"] + "#")
    # The same keys on a second call
    assert await get(client, "/identifiers") == found


async def test_identifiers_name_status_config_and_signers(client):
    found = {(e["role"], e["instance"]): e for e in await get(client, "/identifiers")}
    # The default status issuer adds revocation entries from status "default"
    assert found[("issuer", "status")]["status"] == {
        "service": "default",
        "statusPurposes": ["revocation"],
        "indexAllocator": DEFAULT_INDEX_ALLOCATOR,
    }
    assert "status" not in found[("issuer", "rdfc")]
    signer = found[("status", "default")]
    assert signer["issuer"] == "status"
    assert signer["id"] == found[("issuer", "status")]["id"]


async def test_identifiers_give_the_index_allocator():
    allocator = "urn:uuid:5f0c8a3e-7d2b-4c61-9a4e-2b8f1d6c3e70"
    profile = await make_profile(
        issuers=[
            {
                "id": "listed",
                "cryptosuites": ["eddsa-rdfc-2022"],
                "status": {
                    "service": "lists",
                    "statusPurposes": ["revocation", "suspension"],
                    "indexAllocator": allocator,
                },
            }
        ],
        statuses=[{"id": "lists", "issuer": "listed"}],
    )
    client = await open_client(profile)
    try:
        found = await get(client, "/identifiers")
    finally:
        await client.close()
    issuer, status_entry = found[0], found[1]
    assert issuer["status"] == {
        "service": "lists",
        "statusPurposes": ["revocation", "suspension"],
        "indexAllocator": allocator,
    }
    assert status_entry == {
        "id": issuer["id"],
        "role": "status",
        "instance": "lists",
        "issuer": "listed",
    }


async def test_each_profile_sees_its_own_records(client, profile):
    """With multitenancy each tenant's token gives its own wallet's profile."""
    other = await make_profile()
    await add_workflow(Store(profile), "mine")
    await add_workflow(Store(other), "theirs")
    other_client = await open_client(other)
    try:
        assert [w["id"] for w in await get(client, "/workflows")] == ["mine"]
        assert [w["id"] for w in await get(other_client, "/workflows")] == ["theirs"]
        mine = await get(client, "/identifiers")
        theirs = await get(other_client, "/identifiers")
        assert {e["id"] for e in mine}.isdisjoint({e["id"] for e in theirs})
    finally:
        await other_client.close()


async def test_swagger_describes_the_vcalm_tag(client):
    response = await client.get("/api/docs/swagger.json")
    swagger = await response.json()
    assert any(tag["name"] == "vcalm" for tag in swagger["tags"])
    assert "/w3c/vcalm/workflows" in swagger["paths"]
