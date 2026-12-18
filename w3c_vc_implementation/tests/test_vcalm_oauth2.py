"""OAuth 2.0 client credentials and Bearer checks on the VCALM endpoints."""

import base64
import hashlib

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from vcalm_instances import provision

from w3c_vc_implementation.common.config import Config
from w3c_vc_implementation.common.server import CONFIG_KEY
from w3c_vc_implementation.specs.vcalm.v1_0 import routes

SECRET = "test-secret-value"
PUBLIC = "http://localhost:8080"


def config(**oauth2):
    return Config(
        host="127.0.0.1",
        port=8080,
        oauth2={
            "required": True,
            "clients": [
                {
                    "client_id": "suite",
                    "client_secret_sha256": hashlib.sha256(SECRET.encode()).hexdigest(),
                    "scopes": ["read:/", "write:/", "write:/exchanges"],
                }
            ],
            **oauth2,
        },
    )


@pytest.fixture
async def client():
    app = web.Application()
    app[CONFIG_KEY] = config()
    routes.register(app)
    await provision(app)
    async with TestClient(TestServer(app)) as client:
        yield client


async def get_token(client, **form):
    data = {
        "grant_type": "client_credentials",
        "client_id": "suite",
        "client_secret": SECRET,
    }
    data.update(form)
    return await client.post("/oauth2/token", data=data)


async def test_token_endpoint(client):
    response = await get_token(client)
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    body = await response.json()
    assert body["token_type"] == "Bearer" and body["expires_in"] == 3600
    assert body["scope"] == "read:/ write:/ write:/exchanges"

    basic = base64.b64encode(f"suite:{SECRET}".encode()).decode()
    headed = await client.post(
        "/oauth2/token",
        data={"grant_type": "client_credentials"},
        headers={"Authorization": f"Basic {basic}"},
    )
    assert headed.status == 200

    wrong = await get_token(client, client_secret="nope")
    assert wrong.status == 401
    assert (await wrong.json())["error"] == "invalid_client"
    grant = await get_token(client, grant_type="password")
    assert (await grant.json())["error"] == "unsupported_grant_type"
    scope = await get_token(client, scope="write:/admin-only")
    assert (await scope.json())["error"] == "invalid_scope"
    target = await get_token(client, audience="https://elsewhere.example/")
    assert (await target.json())["error"] == "invalid_target"
    meta = await (await client.get("/.well-known/oauth-authorization-server")).json()
    assert meta["token_endpoint"] == f"{PUBLIC}/oauth2/token"


async def test_bearer_required_on_coordinator_endpoints(client):
    challenge = await client.post("/verifiers/default/challenges")
    assert challenge.status == 401
    assert challenge.headers["WWW-Authenticate"] == "Bearer"
    invalid = await client.post(
        "/verifiers/default/challenges", headers={"Authorization": "Bearer nope"}
    )
    assert invalid.status == 401
    assert 'error="invalid_token"' in invalid.headers["WWW-Authenticate"]

    token = (await (await get_token(client)).json())["access_token"]
    allowed = await client.post(
        "/verifiers/default/challenges", headers={"Authorization": f"Bearer {token}"}
    )
    assert allowed.status == 200


async def test_scopes_and_audience(client):
    form = {"scope": "read:/", "audience": f"{PUBLIC}/issuers/rdfc"}
    token = (await (await get_token(client, **form)).json())["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert (await client.get("/issuers/rdfc", headers=headers)).status == 200
    other = await client.get("/issuers/jcs", headers=headers)
    assert other.status == 403
    write = await client.post("/issuers/rdfc/credentials/issue", json={}, headers=headers)
    assert write.status == 403
    assert 'error="insufficient_scope"' in write.headers["WWW-Authenticate"]


async def test_open_endpoints_need_no_token(client):
    token = (await (await get_token(client)).json())["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    created = await client.post(
        "/workflows",
        json={"initialStep": "a", "steps": {"a": {}}},
        headers=headers,
    )
    assert created.status == 201
    path = created.headers["Location"][len(PUBLIC) :]
    exchange = await client.post(path + "/exchanges", json={}, headers=headers)
    exchange_path = exchange.headers["Location"][len(PUBLIC) :]
    assert (await client.get(exchange_path)).status == 401
    assert (await client.get(exchange_path + "/protocols")).status == 200
    assert (await client.get(exchange_path + "/request")).status == 200
    assert (await client.post(exchange_path, json={})).status == 200
