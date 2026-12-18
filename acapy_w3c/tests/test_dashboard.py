"""The dashboard: page, sessions, permissions, aliases, lists and manifest."""

import hashlib
import io
import os
import stat
import uuid
from urllib.parse import quote, unquote, urlsplit

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aries_askar import Key, KeyAlg

from acapy_w3c.common.config import Config, dashboard_settings
from acapy_w3c.dashboard import auth, build_app, dashboard_config, sign

PLUGIN = "http://plugin.test"
DASHBOARD = "http://dashboard.test"
VC_V2 = "https://www.w3.org/ns/credentials/v2"
SECRET = "dashboard-test-secret"
KEY = Key.generate(KeyAlg.ED25519)
GRANTED = sign.did_of(KEY)
STRANGER = sign.did_of(Key.generate(KeyAlg.ED25519))
DID_AUTH_WORKFLOW = {
    "initialStep": "auth",
    "steps": {
        "auth": {
            "createChallenge": True,
            "verifiablePresentationRequest": {
                "query": [
                    {
                        "type": "DIDAuthentication",
                        "acceptedMethods": [{"method": "key"}],
                        "acceptedCryptosuites": [{"cryptosuite": "eddsa-rdfc-2022"}],
                    }
                ],
                "domain": "https://verifier.example",
            },
        }
    },
}


def make_config(**extra) -> Config:
    return Config(
        host="127.0.0.1",
        port=8090,
        base_url=PLUGIN,
        dashboard={
            "port": 8091,
            "base_url": DASHBOARD,
            "grants": {GRANTED: ["create", "manage"]},
        },
        **extra,
    )


async def open_client(config: Config):
    app = build_app(config, None, web.Application())
    client = TestClient(TestServer(app))
    await client.start_server()
    return client


@pytest.fixture
async def client():
    client = await open_client(make_config())
    yield client
    await client.close()


@pytest.fixture
async def oauth_client():
    client = await open_client(
        make_config(
            oauth2={
                "clients": [
                    {
                        "client_id": "suite",
                        "client_secret_sha256": hashlib.sha256(
                            SECRET.encode()
                        ).hexdigest(),
                        "scopes": ["read:/", "write:/"],
                    }
                ]
            }
        )
    )
    yield client
    await client.close()


async def sign_in(client, did=GRANTED, key=KEY, scopes=("create", "manage")):
    response = await client.post("/session", json={"did": did})
    assert response.status == 201, await response.text()
    if not scopes:
        return
    challenge = await client.post("/session/challenge", json={"scopes": list(scopes)})
    assert challenge.status == 200, await challenge.text()
    text = (await challenge.json())["challenge"]
    added = await client.post(
        "/session/signature", json={"signature": sign.sign(key, text)}
    )
    assert added.status == 200, await added.text()


def path_of(url: str) -> str:
    return urlsplit(url).path


# Page


async def test_browsers_get_the_page_on_any_path(client):
    for path in ("/", "/workflows", "/workflows/x/exchanges/y", "/credentials/issue"):
        response = await client.get(path, headers={"Accept": "text/html,*/*"})
        assert response.status == 200
        assert response.content_type == "text/html"
        assert "script-src 'sha256-" in response.headers["Content-Security-Policy"]
        assert 'id="tabs"' in await response.text()


async def test_page_title_comes_from_configuration():
    config = make_config()
    config.dashboard["title"] = "My Implementation"
    client = await open_client(config)
    try:
        text = await (await client.get("/", headers={"Accept": "text/html"})).text()
        assert "<title>My Implementation</title>" in text
    finally:
        await client.close()


# Sessions and permissions


async def test_reads_need_a_session(client):
    response = await client.get("/workflows", headers={"Accept": "application/json"})
    assert response.status == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert (await response.json())["status"] == 401


async def test_sign_in_gives_read_only(client):
    await sign_in(client, scopes=())
    session = await (await client.get("/session")).json()
    assert session["did"] == GRANTED and session["scopes"] == ["read"]
    assert session["grantable"] == ["create", "manage"]
    assert (await client.get("/workflows")).status == 200
    created = await client.post("/workflows", json=DID_AUTH_WORKFLOW)
    assert created.status == 403
    assert "create" in (await created.json())["detail"]


async def test_sign_in_refuses_other_dids(client):
    for did in ("did:example:123", "did:key:zNotAKey", None):
        response = await client.post("/session", json={"did": did})
        assert response.status == 400


async def test_signed_challenge_adds_permissions(client):
    await sign_in(client)
    session = await (await client.get("/session")).json()
    assert session["scopes"] == ["read", "create", "manage"]
    created = await client.post("/workflows", json=DID_AUTH_WORKFLOW)
    assert created.status == 201, await created.text()
    assert created.headers["Location"].startswith(DASHBOARD + "/workflows/")


async def test_challenge_names_the_session(client):
    await sign_in(client, scopes=())
    response = await client.post("/session/challenge", json={"scopes": ["create"]})
    text = (await response.json())["challenge"]
    assert f"origin: {DASHBOARD}\n" in text
    assert f"did: {GRANTED}\n" in text
    assert "scopes: create\n" in text


async def test_challenge_refuses_scopes_not_granted(client):
    await sign_in(client, did=STRANGER, scopes=())
    response = await client.post("/session/challenge", json={"scopes": ["create"]})
    assert response.status == 403
    unknown = await client.post("/session/challenge", json={"scopes": ["admin"]})
    assert unknown.status == 400


async def test_challenge_needs_a_session(client):
    response = await client.post("/session/challenge", json={"scopes": ["create"]})
    assert response.status == 401


async def test_wrong_signature_adds_nothing(client):
    await sign_in(client, scopes=())
    challenge = await client.post("/session/challenge", json={"scopes": ["create"]})
    text = (await challenge.json())["challenge"]
    other = Key.generate(KeyAlg.ED25519)
    for signature in (sign.sign(other, text), sign.sign(KEY, text + "x"), "zzz", ""):
        response = await client.post("/session/signature", json={"signature": signature})
        assert response.status == 400
    session = await (await client.get("/session")).json()
    assert session["scopes"] == ["read"]


async def test_signature_without_challenge_is_refused(client):
    await sign_in(client, scopes=())
    response = await client.post(
        "/session/signature", json={"signature": sign.sign(KEY, "anything")}
    )
    assert response.status == 400


async def test_sign_out(client):
    await sign_in(client)
    assert (await client.delete("/session")).status == 204
    assert (await client.get("/workflows")).status == 401


async def test_session_cookie_is_http_only(client):
    response = await client.post("/session", json={"did": GRANTED})
    cookie = response.cookies[auth.COOKIE]
    assert cookie["httponly"] and cookie["samesite"] == "Strict"


# Bearer tokens (VCALM 2.4), as the test suites send them


async def token(client, scope=None, audience=DASHBOARD + "/"):
    form = {
        "grant_type": "client_credentials",
        "client_id": "suite",
        "client_secret": SECRET,
        "audience": audience,
    }
    if scope:
        form["scope"] = scope
    response = await client.post("/oauth2/token", data=form)
    assert response.status == 200, await response.text()
    return (await response.json())["access_token"]


async def test_bearer_token_gives_its_scopes(oauth_client):
    write = {"Authorization": f"Bearer {await token(oauth_client)}"}
    created = await oauth_client.post("/workflows", json=DID_AUTH_WORKFLOW, headers=write)
    assert created.status == 201, await created.text()
    read = {"Authorization": f"Bearer {await token(oauth_client, 'read:/')}"}
    assert (await oauth_client.get("/workflows", headers=read)).status == 200
    refused = await oauth_client.post("/workflows", json=DID_AUTH_WORKFLOW, headers=read)
    assert refused.status == 403


async def test_unknown_bearer_token_is_refused(oauth_client):
    response = await oauth_client.get(
        "/workflows", headers={"Authorization": "Bearer nope"}
    )
    assert response.status == 401


async def test_plugin_token_does_not_open_the_dashboard(oauth_client):
    plugin = {"Authorization": f"Bearer {await token(oauth_client, None, PLUGIN + '/')}"}
    response = await oauth_client.get("/workflows", headers=plugin)
    assert response.status == 403


# Workflows, exchanges and interactions


async def make_exchange(client) -> str:
    created = await client.post("/workflows", json=DID_AUTH_WORKFLOW)
    exchange = await client.post(
        path_of(created.headers["Location"]) + "/exchanges", json={"variables": {}}
    )
    assert exchange.status == 201, await exchange.text()
    return exchange.headers["Location"]


async def test_workflow_and_exchange_lists(client):
    await sign_in(client)
    exchange = await make_exchange(client)
    assert exchange.startswith(DASHBOARD + "/workflows/")
    workflows = await (await client.get("/workflows")).json()
    assert len(workflows) == 1 and workflows[0]["exchanges"] == 1
    workflow_path = path_of(exchange).rsplit("/exchanges/", 1)[0]
    exchanges = await (await client.get(workflow_path + "/exchanges")).json()
    assert exchanges[0]["url"] == exchange
    assert exchanges[0]["state"] == "pending"


async def test_exchange_participation_and_vpr_are_open(client):
    await sign_in(client)
    exchange = path_of(await make_exchange(client))
    await client.delete("/session")
    vpr = await client.get(exchange + "/vpr")
    assert vpr.status == 200, await vpr.text()
    assert "verifiablePresentationRequest" in await vpr.json()
    participated = await client.post(exchange, json={})
    assert participated.status == 200
    assert (await client.get(exchange)).status == 401


async def test_interaction_urls(client):
    await sign_in(client)
    exchange = await make_exchange(client)
    created = await client.post("/interactions", json={"exchange": exchange})
    assert created.status == 201, await created.text()
    url = (await created.json())["interactionUrl"]
    assert url.startswith(DASHBOARD + "/interactions/") and url.endswith("?iuv=1")
    listed = await (await client.get("/interactions")).json()
    assert listed[0]["interactionUrl"] == url and listed[0]["exchange"] == exchange
    interaction = urlsplit(url)
    # The interaction URL keeps its own page for browsers (VCALM 3.7)
    page = await client.get(
        f"{interaction.path}?{interaction.query}", headers={"Accept": "text/html"}
    )
    assert page.status == 200 and 'id="tabs"' not in await page.text()
    protocols = await client.get(
        interaction.path + "/protocols", headers={"Accept": "application/json"}
    )
    assert protocols.status == 200
    assert "protocols" in await protocols.json()


async def test_interaction_for_a_plugin_exchange_is_refused(client):
    await sign_in(client)
    exchange = await make_exchange(client)
    foreign = exchange.replace(DASHBOARD, PLUGIN)
    response = await client.post("/interactions", json={"exchange": foreign})
    assert response.status == 400


# Credentials and status lists


async def issuer_did(client, instance=None) -> str:
    found = await (await client.get("/identifiers")).json()
    return next(
        entry["id"]
        for entry in found
        if entry["role"] == "issuer"
        and (entry["instance"] == instance if instance else entry["dashboard"])
    )


async def credential(client, instance=None, **extra):
    return {
        "@context": [VC_V2, "https://www.w3.org/ns/credentials/examples/v2"],
        "type": ["VerifiableCredential", "ExampleDegreeCredential"],
        "id": f"urn:uuid:{uuid.uuid4()}",
        "issuer": await issuer_did(client, instance),
        "credentialSubject": {"id": "did:example:subject", "name": "Ada"},
        **extra,
    }


async def test_issue_verify_get_delete(client):
    await sign_in(client)
    issued = await client.post(
        "/credentials/issue", json={"credential": await credential(client), "options": {}}
    )
    assert issued.status == 201, await issued.text()
    vc = (await issued.json())["verifiableCredential"]
    verified = await client.post("/credentials/verify", json={"verifiableCredential": vc})
    assert verified.status == 200, await verified.text()
    listed = await (await client.get("/credentials")).json()
    assert [entry["id"] for entry in listed] == [vc["id"]]
    path = "/credentials/" + quote(vc["id"], safe="")
    got = await client.get(path)
    assert got.status == 200
    assert (await got.json())["verifiableCredential"]["id"] == vc["id"]
    assert (await client.delete(path)).status == 202
    assert (await client.get(path)).status == 404


async def test_status_lists_use_dashboard_urls(client):
    await sign_in(client)
    issued = await client.post(
        "/credentials/issue", json={"credential": await credential(client), "options": {}}
    )
    vc = (await issued.json())["verifiableCredential"]
    entries = vc["credentialStatus"]
    entry = entries[0] if isinstance(entries, list) else entries
    list_url = entry["statusListCredential"]
    assert list_url.startswith(DASHBOARD + "/status-lists/")
    # Status list credentials are open
    await client.delete("/session")
    fetched = await client.get(path_of(list_url))
    assert fetched.status == 200, await fetched.text()
    await sign_in(client)
    listed = await (await client.get("/status-lists")).json()
    assert [record["url"] for record in listed] == [list_url]
    assert listed[0]["allocated"] == 1
    updated = await client.post(
        "/credentials/status",
        json={
            "credentialId": vc["id"],
            "credentialStatus": {
                "type": "BitstringStatusListEntry",
                "statusPurpose": entry["statusPurpose"],
            },
            "status": True,
        },
    )
    assert updated.status == 200, await updated.text()
    listed = await (await client.get("/status-lists")).json()
    assert listed[0]["set"] == 1


async def test_status_update_needs_manage(client):
    await sign_in(client, scopes=("create",))
    response = await client.post(
        "/credentials/status",
        json={
            "credentialId": "urn:uuid:x",
            "credentialStatus": {
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
            },
            "status": True,
        },
    )
    assert response.status == 403


async def test_create_status_list(client):
    await sign_in(client)
    created = await client.post("/status-lists", json={"statusPurpose": "suspension"})
    assert created.status == 201, await created.text()
    assert created.headers["Location"].startswith(DASHBOARD + "/status-lists/")


# Instances at their own paths, as the suites call them


async def test_instance_paths_are_served(client):
    await sign_in(client)
    issued = await client.post(
        "/issuers/rdfc/credentials/issue",
        json={"credential": await credential(client, "rdfc")},
    )
    assert issued.status == 201, await issued.text()
    vc = (await issued.json())["verifiableCredential"]
    verified = await client.post(
        "/verifiers/default/credentials/verify", json={"verifiableCredential": vc}
    )
    assert verified.status == 200


# Identifiers and the implementation


async def test_identifiers(client):
    await sign_in(client, scopes=())
    found = await (await client.get("/identifiers")).json()
    roles = {(entry["role"], entry["instance"]) for entry in found}
    assert ("issuer", "status") in roles and ("holder", "default") in roles
    assert [e["instance"] for e in found if e["dashboard"]] == ["status", "default"]
    await client.delete("/session")
    resolved = await client.get("/identifiers/" + found[0]["id"])
    assert resolved.status == 200
    result = await resolved.json(content_type=None)
    assert result["didDocument"]["id"] == found[0]["id"]


async def test_implementation_manifest(client):
    await sign_in(client)
    await client.post("/interactions", json={"exchange": await make_exchange(client)})
    data = await (await client.get("/implementation")).json()
    assert data["baseUrl"] == DASHBOARD and data["oauth2"] is None
    suites = {suite["id"]: suite for suite in data["suites"]}
    assert set(suites) == {
        "vc-data-model-2.0",
        "vc-di-eddsa",
        "vc-bitstring-status-list",
        "vcalm",
    }
    # The VCDM suite sends no credentials: it gets the plugin's endpoints
    vc2 = suites["vc-data-model-2.0"]["implementation"]
    assert vc2["issuers"][0]["endpoint"] == PLUGIN + "/issuers/rdfc/credentials/issue"
    assert suites["vc-data-model-2.0"]["note"]
    assert suites["vc-di-eddsa"]["baseUrl"] == DASHBOARD
    assert vc2["issuers"][0]["id"] == data["issuers"]["rdfc"]
    eddsa = suites["vc-di-eddsa"]["implementation"]
    assert [issuer["tags"] for issuer in eddsa["issuers"]] == [
        ["eddsa-rdfc-2022"],
        ["eddsa-jcs-2022"],
    ]
    vcalm = suites["vcalm"]["implementation"]
    assert vcalm["workflows"][0]["endpoint"] == DASHBOARD
    assert vcalm["workflows"][0]["interactionUrl"].startswith(
        DASHBOARD + "/interactions/"
    )
    assert vcalm["status"][0]["options"]["indexAllocator"].startswith("urn:uuid:")
    assert ["VCALM", "multiProofs"] in [issuer["tags"] for issuer in vcalm["issuers"]]
    config = suites["vc-di-eddsa"]["localConfig"]
    assert config.startswith("//") and "module.exports = {" in config
    assert '"enableInteropTests": true' in config


async def test_implementation_names_the_secret_variable_only(oauth_client):
    headers = {"Authorization": f"Bearer {await token(oauth_client)}"}
    data = await (await oauth_client.get("/implementation", headers=headers)).json()
    assert data["oauth2"]["tokenEndpoint"] == DASHBOARD + "/oauth2/token"
    assert data["oauth2"]["clientSecret"] == "ACAPY_W3C_CLIENT_SECRET"
    for suite in data["suites"]:
        if suite["id"] == "vc-data-model-2.0":
            assert "oauth2" not in suite["implementation"]
            continue
        assert suite["implementation"]["oauth2"] == data["oauth2"]
        assert "ACAPY_W3C_CLIENT_SECRET" in suite["localConfig"]
    assert SECRET not in str(data)


# The signing command line


def test_new_key_file_is_private(tmp_path, capsys):
    path = tmp_path / "key"
    assert sign.main(["new", str(path)]) == 0
    did = capsys.readouterr().out.strip()
    assert did.startswith("did:key:z6Mk")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert sign.main(["did", str(path)]) == 0
    assert capsys.readouterr().out.strip() == did
    # An existing key file is never overwritten
    with pytest.raises(FileExistsError):
        sign.main(["new", str(path)])


def test_signature_verifies(tmp_path, capsys, monkeypatch):
    path = tmp_path / "key"
    sign.main(["new", str(path)])
    did = capsys.readouterr().out.strip()
    challenge = "Add permissions\r\ndid: x\nnonce: y"
    monkeypatch.setattr("sys.stdin", io.StringIO(challenge))
    assert sign.main([str(path)]) == 0
    signature = capsys.readouterr().out.strip()
    assert signature.startswith("z")
    assert auth.verify(did, "Add permissions\ndid: x\nnonce: y\n", signature)
    assert not auth.verify(did, "something else\n", signature)


# The dashboard's own TLS


def test_dashboard_tls_of_its_own():
    config = Config(
        host="127.0.0.1",
        port=8090,
        dashboard={"port": 8091, "tls_cert": "d.pem", "tls_key": "d.key"},
    )
    assert config.dashboard_url == "https://localhost:8091"
    assert config.public_url == "http://localhost:8090"
    served = dashboard_config(config)
    assert (served.tls_cert, served.tls_key, served.port) == ("d.pem", "d.key", 8091)
    assert served.public_url == "https://localhost:8091"
    assert served.server_url == "http://localhost:8090"


def test_dashboard_tls_falls_back_to_the_server():
    config = Config(
        host="127.0.0.1",
        port=8090,
        tls_cert="s.pem",
        tls_key="s.key",
        dashboard={"port": 8091},
    )
    assert config.dashboard_url == "https://localhost:8091"
    assert dashboard_config(config).tls_cert == "s.pem"
    plain = Config(host="127.0.0.1", port=8090, dashboard={"port": 8091})
    assert plain.dashboard_url == "http://localhost:8091"
    assert not dashboard_config(plain).tls


def test_dashboard_tls_needs_both(monkeypatch):
    with pytest.raises(ValueError):
        dashboard_settings({"port": 8091, "tls_cert": "d.pem"})
    monkeypatch.setenv("ACAPY_W3C_DASHBOARD_TLS_CERT", "e.pem")
    monkeypatch.setenv("ACAPY_W3C_DASHBOARD_TLS_KEY", "e.key")
    settings = dashboard_settings({"port": "8091"})
    assert (settings["tls_cert"], settings["tls_key"]) == ("e.pem", "e.key")


async def test_page_has_its_favicon(client):
    response = await client.get("/", headers={"Accept": "text/html"})
    text = await response.text()
    icon = text.split('<link rel="icon" type="image/svg+xml" href="')[1].split('"')[0]
    svg = unquote(icon.removeprefix("data:image/svg+xml,"))
    assert svg.startswith("<svg") and "<rect" in svg and "#1d4ed8" in svg
    assert "img-src data:;" in response.headers["Content-Security-Policy"]


def test_page_policy_without_images():
    from acapy_w3c.dashboard import routes as dashboard_routes

    assert "img-src" not in dashboard_routes.ui_content_security_policy("<p></p>")
