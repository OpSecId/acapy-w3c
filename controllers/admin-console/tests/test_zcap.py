import pytest

from admin_console.settings import Settings
from admin_console.zcap import RootController, instance_url, root_id

from .conftest import sign_in

SEED = "0" * 32
# The did:key of SEED, as askar derives it (Key.from_secret_bytes)
DID = "did:key:z6MkgKA7yrw5kYSiDuQFcye4bMaJpcfHFry3Bx45pdWh3s8i"
ENV = {"AGENT_VCALM_URL": "http://agent:8080", "AGENT_ADMIN_URL": "http://agent:8020"}


def test_the_seed_gives_the_did_and_multikeys():
    root = RootController(SEED)
    assert root.did == DID
    assert root.key_id == f"{DID}#{DID[8:]}"
    assert root.public_key_multibase == DID[8:]
    assert root.secret_key_multibase.startswith("z3u2")
    assert SEED not in repr(root) and root.secret_key_multibase not in repr(root)


def test_settings_need_a_32_character_seed():
    settings = Settings.from_env({**ENV, "ROOT_CONTROLLER_SEED": SEED})
    assert settings.root_seed == SEED
    assert SEED not in repr(settings)
    with pytest.raises(ValueError, match="32 characters"):
        Settings.from_env({**ENV, "ROOT_CONTROLLER_SEED": SEED[1:]})


def test_root_capabilities_are_per_instance():
    public = "https://vc.example"
    assert instance_url(public, "/issuers/rdfc/credentials/issue") == (
        "https://vc.example/issuers/rdfc"
    )
    assert instance_url(public, "/workflows/w1/exchanges/x1") == (
        "https://vc.example/workflows"
    )
    assert instance_url(public, "/1.0/identifiers/did:key:z6Mk") is None
    assert root_id("https://vc.example/issuers/rdfc") == (
        "urn:zcap:root:https%3A%2F%2Fvc.example%2Fissuers%2Frdfc"
    )


def test_open_paths_are_not_signed():
    root = RootController(SEED)
    assert root.headers("GET", "http://vc.example/statuses", "http://vc.example") == {}


@pytest.fixture
async def zcap_client(fake, make_client):
    fake.root_did = DID
    client = await make_client(root_seed=SEED, client_id=None, client_secret=None)
    await sign_in(client)
    return client


async def test_calls_invoke_the_instance_root_capability(fake, zcap_client):
    response = await zcap_client.post(
        "/workflows", json={"initialStep": "a", "steps": {"a": {}}}
    )
    assert response.status == 201, await response.text()
    response = await zcap_client.get("/workflows/w1")
    assert response.status == 200
    response = await zcap_client.post(
        "/credentials/issue", json={"credential": {"type": ["VerifiableCredential"]}}
    )
    assert response.status == 201, await response.text()
    workflows = root_id(f"{fake.base}/workflows")
    assert fake.invocations[:2] == [
        f'zcap id="{workflows}",action="write"',
        f'zcap id="{workflows}",action="read"',
    ]
    assert fake.invocations[2].startswith(f'zcap id="{root_id(fake.base + "/issuers/")}')
    assert fake.tokens_issued == 0


async def test_calls_name_the_public_host(fake, make_client):
    fake.root_did = DID
    fake.public_url = "https://vc.example"
    client = await make_client(
        root_seed=SEED, agent_public_url="https://vc.example", client_id=None
    )
    await sign_in(client)
    response = await client.get("/workflows/w1")
    # Signed for vc.example and its root capability, sent to the agent's address
    assert response.status == 404
    assert fake.invocations == [
        f'zcap id="{root_id("https://vc.example/workflows")}",action="read"'
    ]


async def test_another_root_controller_is_refused(fake, zcap_client):
    fake.root_did = RootController("1" * 32).did
    response = await zcap_client.get("/workflows/w1")
    assert response.status == 401


async def test_the_implementation_names_the_root_controller(zcap_client):
    data = await (await zcap_client.get("/implementation")).json()
    assert data["rootController"] == DID


async def test_paths_are_signed_as_sent(fake, zcap_client):
    # The console quotes the id; aiohttp sends ':' unquoted, and that is signed
    response = await zcap_client.get("/credentials/urn:uuid:7d0f")
    assert response.status == 404, await response.text()
