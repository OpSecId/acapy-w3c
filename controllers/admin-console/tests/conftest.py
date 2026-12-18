import json

import base58
import pytest
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from admin_console.app import build_app
from admin_console.settings import Settings

from .fake_agent import API_KEY, CLIENT, FakeAgent

CONSOLE = "http://console.example"


def did_of(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return "did:key:z" + base58.b58encode(b"\xed\x01" + raw).decode()


KEY = Ed25519PrivateKey.generate()
DID = did_of(KEY)
OTHER_KEY = Ed25519PrivateKey.generate()


@pytest.fixture
def fake():
    return FakeAgent()


@pytest.fixture
async def agent_server(fake):
    server = TestServer(fake.app())
    await server.start_server()
    fake.base = str(server.make_url("")).rstrip("/")
    yield server
    await server.close()


def make_settings(fake, **extra) -> Settings:
    values = {
        "agent_url": fake.base,
        "agent_admin_url": fake.base,
        "admin_api_key": API_KEY,
        "client_id": CLIENT[0],
        "client_secret": CLIENT[1],
        "base_url": CONSOLE,
        "grants": {DID: ["create", "manage"]},
        "db_path": ":memory:",
        "sync_seconds": 0,
        **extra,
    }
    return Settings(**values)


@pytest.fixture
async def make_client(fake, agent_server):
    clients = []

    async def make(**extra):
        client = TestClient(TestServer(build_app(make_settings(fake, **extra))))
        await client.start_server()
        clients.append(client)
        return client

    yield make
    for client in clients:
        await client.close()


@pytest.fixture
async def client(make_client):
    return await make_client()


async def sign_in(client, key=KEY, scopes=("create", "manage")):
    """Sign in with the key's did:key and add the scopes."""
    response = await client.post("/session", json={"did": did_of(key)})
    assert response.status == 201, await response.text()
    if not scopes:
        return
    response = await client.post("/session/challenge", json={"scopes": list(scopes)})
    assert response.status == 200, await response.text()
    challenge = (await response.json())["challenge"]
    signature = "z" + base58.b58encode(key.sign(challenge.encode())).decode()
    response = await client.post("/session/signature", json={"signature": signature})
    assert response.status == 200, await response.text()


@pytest.fixture
async def signed_in(client):
    await sign_in(client)
    return client


async def sync(client):
    """Run a full index sync of the console."""
    from admin_console.context import INDEX_KEY

    await client.server.app[INDEX_KEY].sync()


def body_of(fake, method, path):
    """The last JSON body the fake agent received for a request."""
    for found_method, found_path, body in reversed(fake.requests):
        if (found_method, found_path) == (method, path):
            return body
    raise AssertionError(f"no {method} {path} in {json.dumps(fake.requests)}")
