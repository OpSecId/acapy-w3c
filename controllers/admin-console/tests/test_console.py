"""Tests of the admin console against a fake agent."""

import asyncio
import json

import pytest

from admin_console import auth, sign
from admin_console.settings import Settings

from .conftest import CONSOLE, OTHER_KEY, body_of, did_of, sign_in, sync
from .fake_agent import ALLOCATOR, jwt

# Settings


def test_settings_need_the_agent_urls():
    with pytest.raises(ValueError, match="AGENT_VCALM_URL"):
        Settings.from_env({"AGENT_ADMIN_URL": "http://admin"})
    # AGENT_URL is not read
    with pytest.raises(ValueError, match="AGENT_VCALM_URL"):
        Settings.from_env({"AGENT_URL": "http://agent", "AGENT_ADMIN_URL": "http://a"})
    with pytest.raises(ValueError, match="AGENT_ADMIN_URL"):
        Settings.from_env({"AGENT_VCALM_URL": "http://agent"})


def test_settings_defaults():
    settings = Settings.from_env(
        {"AGENT_VCALM_URL": "http://agent:8080/", "AGENT_ADMIN_URL": "http://agent:8031"}
    )
    assert settings.agent_url == "http://agent:8080"
    assert settings.agent_public_url == "http://agent:8080"
    assert settings.base_url == "http://localhost:8000"
    assert (settings.issuer, settings.verifier, settings.holder, settings.status) == (
        "status",
        "default",
        "default",
        "default",
    )
    assert settings.client_id is None
    assert settings.implementation == "w3c-vc-implementation"


def test_settings_read_the_console_public_url():
    urls = {"AGENT_VCALM_URL": "http://agent", "AGENT_ADMIN_URL": "http://admin"}
    settings = Settings.from_env(
        {**urls, "CONSOLE_PUBLIC_URL": "https://console.example/"}
    )
    assert settings.base_url == "https://console.example"
    # BASE_URL is not read
    settings = Settings.from_env({**urls, "BASE_URL": "https://console.example"})
    assert settings.base_url == "http://localhost:8000"


def test_implementation_name_falls_back_to_the_title():
    urls = {"AGENT_VCALM_URL": "http://agent", "AGENT_ADMIN_URL": "http://admin"}
    titled = Settings.from_env({**urls, "CONSOLE_TITLE": "Example Agent"})
    assert titled.implementation == "Example Agent"
    named = Settings.from_env(
        {**urls, "CONSOLE_TITLE": "Example Agent", "CONSOLE_IMPLEMENTATION": "Other"}
    )
    assert named.implementation == "Other"


def test_settings_read_grants_and_accent():
    settings = Settings.from_env(
        {
            "AGENT_VCALM_URL": "http://agent",
            "AGENT_ADMIN_URL": "http://admin",
            "CONSOLE_GRANTS": '{"did:key:z6Mk1": ["create", "root"]}',
            "CONSOLE_ACCENT": "#ABCDEF",
        }
    )
    assert settings.grants == {"did:key:z6Mk1": ["create"]}
    assert settings.accent == "#abcdef"
    assert (
        Settings.from_env(
            {"AGENT_VCALM_URL": "a", "AGENT_ADMIN_URL": "b", "CONSOLE_ACCENT": "blue"}
        ).accent
        is None
    )


def test_settings_need_both_client_values():
    with pytest.raises(ValueError, match="AGENT_CLIENT_SECRET"):
        Settings.from_env(
            {"AGENT_VCALM_URL": "a", "AGENT_ADMIN_URL": "b", "AGENT_CLIENT_ID": "c"}
        )


# Page and sessions


async def test_browsers_get_the_page_with_its_policy(client):
    response = await client.get("/credentials", headers={"Accept": "text/html"})
    assert response.status == 200
    text = await response.text()
    assert "<title>VCALM Admin Console</title>" in text
    policy = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "connect-src 'self'" in policy
    assert response.headers["Cache-Control"] == "no-store"


async def test_reads_need_a_session(client):
    for path in (
        "/workflows",
        "/interactions",
        "/credentials",
        "/status-lists",
        "/identifiers",
    ):
        response = await client.get(path, headers={"Accept": "application/json"})
        assert response.status == 401, path


async def test_the_implementation_is_public_without_live_records(fake, signed_in):
    fake.workflows["w1"] = {"id": "w1"}
    fake.add_exchange("w1", "x1")
    await signed_in.post(
        "/interactions", json={"exchange": f"{fake.base}/workflows/w1/exchanges/x1"}
    )
    await sync(signed_in)
    full = await (await signed_in.get("/implementation")).json()
    vcalm = {s["id"]: s for s in full["suites"]}["vcalm"]["implementation"]
    assert full["oauth2"] and "interactionUrl" in vcalm["workflows"][0]
    # A visitor without a session
    signed_in.session.cookie_jar.clear()
    response = await signed_in.get(
        "/implementation", headers={"Accept": "application/json"}
    )
    assert response.status == 200
    public = await response.json()
    assert public["oauth2"] is None
    assert public["baseUrl"] == fake.base and public["issuers"] == full["issuers"]
    for suite in public["suites"]:
        assert "oauth2" not in suite["implementation"]
        assert "interactionUrl" not in json.dumps(suite)
        assert "clientId" not in suite["localConfig"]
    assert (await signed_in.get("/workflows")).status == 401


async def test_sign_in_gives_read_only(client):
    await sign_in(client, scopes=())
    assert (await client.get("/workflows")).status == 200
    response = await client.post("/workflows", json={"initialStep": "a", "steps": {}})
    assert response.status == 403


async def test_session_cookie_is_http_only_and_secure_on_https(make_client):
    client = await make_client(base_url="https://console.example")
    response = await client.post("/session", json={"did": did_of(OTHER_KEY)})
    cookie = response.cookies[auth.COOKIE]
    assert cookie["httponly"] and cookie["samesite"] == "Strict"
    assert cookie["secure"]


async def test_challenge_refuses_scopes_not_granted(client):
    await sign_in(client, key=OTHER_KEY, scopes=())
    response = await client.post("/session/challenge", json={"scopes": ["create"]})
    assert response.status == 403


async def test_wrong_signature_adds_nothing(client):
    await sign_in(client, scopes=())
    await client.post("/session/challenge", json={"scopes": ["create"]})
    signature = "z" + "1" * 86
    response = await client.post("/session/signature", json={"signature": signature})
    assert response.status == 400
    session = await (await client.get("/session")).json()
    assert session["scopes"] == ["read"]


async def test_sign_out(signed_in):
    assert (await signed_in.delete("/session")).status == 204
    assert (await signed_in.get("/workflows")).status == 401


def test_sign_cli_signature_verifies(tmp_path):
    path = tmp_path / "key"
    did = sign.new_key(path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert sign.did_of(sign.load_key(path)) == did
    challenge = "Add permissions\nnonce: 1"
    signature = sign.sign(sign.load_key(path), challenge)
    assert auth.verify(did, challenge + "\n", signature)
    assert not auth.verify(did, "something else\n", signature)


# Index


async def test_index_lists_the_agent_records(fake, signed_in):
    fake.workflows["w1"] = {"id": "w1"}
    fake.add_exchange("w1", "x1")
    fake.add_exchange("w1", "x2")
    fake.credentials["urn:c1"] = {
        "issuer": "status",
        "verifiableCredential": {"id": "urn:c1", "type": ["VerifiableCredential"]},
    }
    fake.credentials["urn:c2"] = {
        "issuer": "other",
        "verifiableCredential": {"id": "urn:c2"},
    }
    await sync(signed_in)
    workflows = await (await signed_in.get("/workflows")).json()
    assert [(w["id"], w["exchanges"]) for w in workflows] == [("w1", 2)]
    exchanges = await (await signed_in.get("/workflows/w1/exchanges")).json()
    assert [x["id"] for x in exchanges] == ["x1", "x2"]
    assert "variables" not in exchanges[0]
    credentials = await (await signed_in.get("/credentials")).json()
    assert [c["id"] for c in credentials] == ["urn:c1"]
    identifiers = await (await signed_in.get("/identifiers")).json()
    chosen = [(e["role"], e["instance"]) for e in identifiers if e["console"]]
    assert chosen == [("issuer", "status"), ("holder", "default")]


async def test_index_drops_what_the_agent_no_longer_has(fake, signed_in):
    fake.workflows["w1"] = {"id": "w1"}
    fake.add_exchange("w1", "x1")
    await sync(signed_in)
    del fake.workflows["w1"]
    await sync(signed_in)
    assert await (await signed_in.get("/workflows")).json() == []
    assert await (await signed_in.get("/workflows/w1/exchanges")).json() == []


async def test_admin_lists_are_read_page_by_page(fake, client):
    from admin_console.context import AGENT_KEY

    for number in range(5):
        fake.workflows[f"w{number}"] = {"id": f"w{number}"}
    agent = client.server.app[AGENT_KEY]
    found = await agent.admin_list("/w3c/vcalm/workflows", page_size=2)
    assert [w["id"] for w in found] == ["w0", "w1", "w2", "w3", "w4"]


async def test_tenant_token_is_fetched_for_a_wallet(fake, make_client):
    client = await make_client(wallet_id="tenant-a", wallet_key="wallet-key")
    await sign_in(client)
    fake.workflows["w1"] = {"id": "w1"}
    await sync(client)
    assert fake.tenant_tokens["tenant-a"]
    assert [w["id"] for w in await (await client.get("/workflows")).json()] == ["w1"]


async def test_tenant_comes_from_the_tenant_token(fake, make_client):
    from admin_console.context import INDEX_KEY

    token = jwt({"wallet_id": "tenant-b"})
    fake.tenant_tokens["tenant-b"] = token
    client = await make_client(admin_api_key=None, tenant_token=token)
    assert client.server.app[INDEX_KEY].tenant == "tenant-b"


# Actions on the agent


async def test_create_workflow_goes_to_the_agent(fake, signed_in):
    response = await signed_in.post(
        "/workflows", json={"initialStep": "start", "steps": {"start": {}}}
    )
    assert response.status == 201
    # The agent's Location becomes the console's page for it
    assert response.headers["Location"] == f"{CONSOLE}/workflows/w1"
    assert body_of(fake, "POST", "/workflows") == {
        "initialStep": "start",
        "steps": {"start": {}},
    }
    # The index has it at once
    workflows = await (await signed_in.get("/workflows")).json()
    assert [w["id"] for w in workflows] == ["w1"]


async def test_the_token_is_kept_and_fetched_again_when_refused(fake, signed_in):
    await signed_in.post("/workflows", json={"initialStep": "a", "steps": {"a": {}}})
    await signed_in.get("/workflows/w1")
    assert fake.tokens_issued == 1
    fake.valid_tokens.clear()
    assert (await signed_in.get("/workflows/w1")).status == 200
    assert fake.tokens_issued == 2


async def test_no_token_without_a_client(fake, make_client):
    fake.require_token = False
    client = await make_client(client_id=None, client_secret=None)
    await sign_in(client)
    response = await client.post("/workflows", json={"initialStep": "a", "steps": {}})
    assert response.status == 201
    assert fake.tokens_issued == 0


async def test_exchange_page_data_has_the_agent_url(fake, signed_in):
    fake.workflows["w1"] = {"id": "w1"}
    response = await signed_in.post("/workflows/w1/exchanges", json={"variables": {}})
    assert response.headers["Location"] == f"{CONSOLE}/workflows/w1/exchanges/x1"
    state = await (await signed_in.get("/workflows/w1/exchanges/x1")).json()
    assert state["url"] == f"{fake.base}/workflows/w1/exchanges/x1"
    assert [
        x["id"] for x in await (await signed_in.get("/workflows/w1/exchanges")).json()
    ] == ["x1"]


async def test_issue_uses_the_console_issuer(fake, signed_in):
    credential = {"id": "urn:c9", "type": ["VerifiableCredential"]}
    response = await signed_in.post(
        "/credentials/issue", json={"credential": credential, "options": {}}
    )
    assert response.status == 201
    assert body_of(fake, "POST", "/issuers/status/credentials/issue")
    listed = await (await signed_in.get("/credentials")).json()
    assert [c["id"] for c in listed] == ["urn:c9"]
    assert (await signed_in.get("/credentials/urn:c9")).status == 200
    assert (await signed_in.delete("/credentials/urn:c9")).status == 204
    assert await (await signed_in.get("/credentials")).json() == []


async def test_agent_problems_are_passed_back(signed_in):
    response = await signed_in.get("/workflows/none")
    assert response.status == 404
    assert (await response.json())["detail"] == "workflow not found"


async def test_status_lists_through_the_index(fake, signed_in):
    response = await signed_in.post("/status-lists", json={"statusPurpose": "revocation"})
    assert response.status == 201
    assert response.headers["Location"] == f"{CONSOLE}/status-lists/l1"
    lists = await (await signed_in.get("/status-lists")).json()
    assert [s["id"] for s in lists] == ["l1"]
    credential = await (await signed_in.get("/status-lists/l1")).json()
    assert credential["id"] == f"{fake.base}/statuses/default/status-lists/l1"
    assert (await signed_in.get("/status-lists/none")).status == 404


async def test_verify_and_present_use_the_console_instances(fake, signed_in):
    await signed_in.post("/credentials/verify", json={"verifiableCredential": {}})
    assert body_of(fake, "POST", "/verifiers/default/credentials/verify")
    await signed_in.post("/presentations", json={"presentation": {"id": "urn:vp"}})
    assert body_of(fake, "POST", "/holders/default/presentations")
    listed = await (await signed_in.get("/presentations")).json()
    assert listed[0]["id"] == "urn:vp:1"


async def test_resolve_did_through_the_agent(client):
    response = await client.get("/identifiers/did:key:z6MkTest")
    assert response.status == 200
    assert response.content_type == "application/did-resolution"
    result = await response.json(content_type=None)
    assert result["didDocument"]["id"] == "did:key:z6MkTest"


async def test_unreachable_agent_gives_502(make_client):
    client = await make_client(agent_url="http://127.0.0.1:9", agent_public_url="")
    await sign_in(client, scopes=())
    response = await client.get("/workflows/w1")
    assert response.status == 502


# Interactions and callbacks (VCALM 3.7, 3.6.8)


async def test_interaction_url_gives_the_exchange_protocols(fake, signed_in):
    fake.workflows["w1"] = {"id": "w1"}
    fake.add_exchange("w1", "x1")
    exchange = f"{fake.base}/workflows/w1/exchanges/x1"
    response = await signed_in.post("/interactions", json={"exchange": exchange})
    assert response.status == 201
    url = (await response.json())["interactionUrl"]
    assert url.startswith(f"{CONSOLE}/interactions/z") and url.endswith("?iuv=1")
    path = url[len(CONSOLE) :]
    answer = await signed_in.get(path, headers={"Accept": "application/json"})
    assert await answer.json() == {
        "protocols": {
            "vcapi": exchange,
            "inviteRequest": exchange + "/invite-request/response",
        }
    }
    page = await signed_in.get(path, headers={"Accept": "text/html"})
    assert page.headers["Content-Type"].startswith("text/html")
    assert "Continue in your digital wallet" in await page.text()
    listed = await (await signed_in.get("/interactions")).json()
    assert listed[0]["exchange"] == exchange and listed[0]["workflowId"] == "w1"


async def test_interaction_from_the_console_url_of_an_exchange(fake, signed_in):
    fake.workflows["w1"] = {"id": "w1"}
    fake.add_exchange("w1", "x1")
    response = await signed_in.post(
        "/interactions", json={"exchange": f"{CONSOLE}/workflows/w1/exchanges/x1"}
    )
    assert response.status == 201
    listed = await (await signed_in.get("/interactions")).json()
    assert listed[0]["exchange"] == f"{fake.base}/workflows/w1/exchanges/x1"


async def test_interaction_refuses_other_and_unknown_exchanges(fake, signed_in):
    foreign = await signed_in.post(
        "/interactions",
        json={"exchange": "https://elsewhere.example/workflows/w/exchanges/x"},
    )
    assert foreign.status == 400
    fake.workflows["w1"] = {"id": "w1"}
    unknown = await signed_in.post(
        "/interactions", json={"exchange": f"{fake.base}/workflows/w1/exchanges/nope"}
    )
    assert unknown.status == 404


async def test_interaction_needs_iuv_and_a_known_id(client):
    assert (await client.get("/interactions/zNope")).status == 400
    assert (await client.get("/interactions/zNope?iuv=1")).status == 404


async def test_callback_is_kept_and_refreshes_the_exchange(fake, signed_in):
    from admin_console.context import STORAGE_KEY

    fake.workflows["w1"] = {"id": "w1"}
    await sync(signed_in)
    fake.add_exchange("w1", "x1", state="complete")
    event = {"data": {"exchangeId": f"{fake.base}/workflows/w1/exchanges/x1"}}
    response = await signed_in.post("/callbacks/cb1", json={"event": event})
    assert response.status == 200
    assert signed_in.server.app[STORAGE_KEY].callbacks("cb1") == [event]
    for _ in range(50):
        exchanges = await (await signed_in.get("/workflows/w1/exchanges")).json()
        if exchanges:
            break
        await asyncio.sleep(0.02)
    assert [x["state"] for x in exchanges] == ["complete"]


async def test_callback_needs_an_exchange_id(client):
    response = await client.post("/callbacks/cb1", json={"event": {"data": {}}})
    assert response.status == 400


# Implementation (test-suite configurations)


async def test_implementation_points_suites_at_the_agent(fake, signed_in):
    fake.workflows["w1"] = {"id": "w1"}
    fake.add_exchange("w1", "x1")
    await signed_in.post(
        "/interactions", json={"exchange": f"{fake.base}/workflows/w1/exchanges/x1"}
    )
    await sync(signed_in)
    data = await (await signed_in.get("/implementation")).json()
    assert data["baseUrl"] == fake.base and data["console"] == CONSOLE
    assert data["oauth2"]["tokenEndpoint"] == f"{fake.base}/oauth2/token"
    suites = {suite["id"]: suite for suite in data["suites"]}
    # Issuers that add status entries are left out of the plain suites
    issuers = suites["vc-di-eddsa"]["implementation"]["issuers"]
    assert [i["endpoint"] for i in issuers] == [
        f"{fake.base}/issuers/rdfc/credentials/issue"
    ]
    assert "oauth2" not in suites["vc-data-model-2.0"]["implementation"]
    status_suite = suites["vc-bitstring-status-list"]["implementation"]
    assert [i["endpoint"] for i in status_suite["issuers"]] == [
        f"{fake.base}/issuers/status/credentials/issue"
    ]
    vcalm = suites["vcalm"]["implementation"]
    assert vcalm["workflows"][0]["interactionUrl"].startswith(f"{CONSOLE}/interactions/")
    assert [(i["endpoint"], i["tags"]) for i in vcalm["issuers"]] == [
        (f"{fake.base}/issuers/status", ["VCALM"]),
        (f"{fake.base}/issuers/multi", ["VCALM", "multiProofs"]),
    ]
    assert vcalm["status"] == [
        {
            "endpoint": f"{fake.base}/statuses/default",
            "tags": ["VCALM"],
            "options": {"indexAllocator": ALLOCATOR},
        }
    ]
    assert "module.exports" in suites["vcalm"]["localConfig"]
