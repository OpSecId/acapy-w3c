"""Authorization capabilities (ZCAPs) on the VCALM endpoints."""

import base64
import gzip
import hashlib
import json
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aries_askar import Key, KeyAlg
from vcalm_instances import provision

from w3c_vc_implementation.common import jsonld, multikey
from w3c_vc_implementation.common.config import Config
from w3c_vc_implementation.common.server import CONFIG_KEY
from w3c_vc_implementation.specs.vc_di_eddsa.v1_0.cryptosuites import (
    ed25519_signature_2020,
)
from w3c_vc_implementation.specs.vcalm.v1_0 import openapi, routes
from w3c_vc_implementation.specs.vcalm.v1_0.auth import zcap

PUBLIC = "https://vc.example"
HOST = "vc.example"


class Party:
    """A did:key key pair that signs requests and delegations."""

    def __init__(self):
        self.key = Key.generate(KeyAlg.ED25519)
        self.did, self.method = multikey.did_key(self.key)
        self.signer = multikey.KeySigner(self.key, self.method)


def iso(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def root_id(instance: str) -> str:
    return zcap.root_id(PUBLIC + instance)


async def delegate(parent, delegator: Party, to: Party, target: str, **extra) -> dict:
    """A capability delegated from ``parent`` (a root id or a capability)."""
    now = datetime.now(UTC)
    created = extra.pop("created", iso(now - timedelta(seconds=1)))
    if isinstance(parent, str):
        parent_id, chain = parent, [parent]
    else:
        parent_id = parent["id"]
        links = parent["proof"]["capabilityChain"]
        chain = [link if isinstance(link, str) else link["id"] for link in links]
        chain.append(parent)
    capability = {
        "@context": [jsonld.ZCAP_V1, jsonld.ED25519_2020_V1],
        "id": f"urn:uuid:{uuid.uuid4()}",
        "parentCapability": parent_id,
        "invocationTarget": PUBLIC + target,
        "controller": to.did,
        "expires": extra.pop("expires", iso(now + timedelta(hours=1))),
        **extra,
    }
    options = {
        "type": "Ed25519Signature2020",
        "created": created,
        "verificationMethod": delegator.method,
        "proofPurpose": "capabilityDelegation",
        "capabilityChain": chain,
    }
    proof = await ed25519_signature_2020.create_proof(
        capability, options, delegator.signer
    )
    return {**capability, "proof": proof}


def sign(
    method: str,
    path: str,
    party: Party,
    capability,
    body: bytes | None = None,
    host: str = HOST,
    action: str | None = None,
) -> dict:
    """Headers of a capability invocation, as ezcap signs them."""
    headers = {"host": host}
    if isinstance(capability, str):
        invocation = f'zcap id="{capability}"'
    else:
        packed = gzip.compress(json.dumps(capability).encode())
        invocation = (
            f'zcap capability="{base64.urlsafe_b64encode(packed).decode().rstrip("=")}"'
        )
    action = action or ("read" if method == "GET" else "write")
    headers["capability-invocation"] = f'{invocation},action="{action}"'
    included = [
        "(key-id)",
        "(created)",
        "(expires)",
        "(request-target)",
        "host",
        "capability-invocation",
    ]
    if body is not None:
        digest = hashlib.sha256(body).digest()
        headers["digest"] = "mh=u" + base64.urlsafe_b64encode(
            b"\x12\x20" + digest
        ).decode().rstrip("=")
        headers["content-type"] = "application/json"
        included += ["content-type", "digest"]
    created = int(time.time())
    expires = created + 600
    pseudo = {
        "(key-id)": party.method,
        "(created)": created,
        "(expires)": expires,
        "(request-target)": f"{method.lower()} {path}",
    }
    text = "\n".join(f"{h}: {pseudo[h] if h in pseudo else headers[h]}" for h in included)
    signature = base64.b64encode(party.key.sign_message(text.encode())).decode()
    headers["authorization"] = (
        f'Signature keyId="{party.method}",headers="{" ".join(included)}",'
        f'signature="{signature}",created="{created}",expires="{expires}"'
    )
    return headers


@pytest.fixture
def root():
    return Party()


@pytest.fixture
def suite():
    return Party()


async def client_for(controller: str, entries=None, **config) -> TestClient:
    app = web.Application()
    app[CONFIG_KEY] = Config(
        host="127.0.0.1",
        port=8080,
        public_url=PUBLIC,
        zcap={"controller": controller, "required": True},
        **config,
    )
    routes.register(app)
    await provision(app, entries)
    client = TestClient(TestServer(app))
    await client.start_server()
    return client


@pytest.fixture
async def client(root):
    client = await client_for(root.did)
    yield client
    await client.close()


async def refused(response, status: int, reason: str) -> None:
    assert response.status == status
    assert reason in (await response.json())["detail"]


async def call(client, method, path, party, capability, body=None, **options):
    headers = sign(method, path, party, capability, body, **options)
    return await client.request(method, path, data=body, headers=headers)


ISSUE = "/issuers/rdfc/credentials/issue"


async def test_without_authorization_is_401(client):
    response = await client.get("/issuers/rdfc")
    assert response.status == 401
    assert response.headers["WWW-Authenticate"].startswith("Signature")


async def test_root_controller_invokes_the_root_capability(client, root):
    response = await call(client, "GET", "/issuers/rdfc", root, root_id("/issuers/rdfc"))
    assert response.status == 200
    # A write with a body: authorized, then refused by the endpoint itself
    response = await call(client, "POST", ISSUE, root, root_id("/issuers/rdfc"), b"{}")
    assert response.status == 400


async def test_open_endpoints_need_no_capability(client):
    response = await client.get("/statuses/default/status-lists/1")
    assert response.status != 401


async def test_another_key_cannot_invoke_the_root(client, suite):
    response = await call(client, "GET", "/issuers/rdfc", suite, root_id("/issuers/rdfc"))
    await refused(response, 403, "signer does not control")


async def test_another_instances_root_is_refused(client, root):
    response = await call(client, "GET", "/issuers/rdfc", root, root_id("/issuers/jcs"))
    await refused(response, 403, "root capability is not this instance")


async def test_delegated_capability(client, root, suite):
    capability = await delegate(
        root_id("/issuers/rdfc"), root, suite, "/issuers/rdfc", allowedAction=["write"]
    )
    response = await call(client, "POST", ISSUE, suite, capability, b"{}")
    assert response.status == 400
    # write only: reading is refused
    response = await call(client, "GET", "/issuers/rdfc", suite, capability)
    await refused(response, 403, 'does not allow "read"')


async def test_attenuated_target(client, root, suite):
    capability = await delegate(root_id("/issuers/rdfc"), root, suite, ISSUE)
    response = await call(client, "POST", ISSUE, suite, capability, b"{}")
    assert response.status == 400
    response = await call(client, "GET", "/issuers/rdfc", suite, capability)
    await refused(response, 403, "not the capability's target")


async def test_second_delegation(client, root, suite):
    third = Party()
    first = await delegate(root_id("/issuers/rdfc"), root, suite, "/issuers/rdfc")
    second = await delegate(first, suite, third, ISSUE)
    response = await call(client, "POST", ISSUE, third, second, b"{}")
    assert response.status == 400
    # A child may not widen its parent's target
    narrow = await delegate(root_id("/issuers/rdfc"), root, suite, ISSUE)
    wide = await delegate(narrow, suite, third, "/issuers/rdfc")
    response = await call(client, "GET", "/issuers/rdfc", third, wide)
    await refused(response, 403, "wider than its parent")


async def test_delegation_by_a_non_controller(client, suite):
    third = Party()
    capability = await delegate(root_id("/issuers/rdfc"), suite, third, "/issuers/rdfc")
    response = await call(client, "GET", "/issuers/rdfc", third, capability)
    await refused(response, 403, "delegated by a non-controller")


async def test_expired_capability(client, root, suite):
    past = datetime.now(UTC) - timedelta(hours=1)
    capability = await delegate(
        root_id("/issuers/rdfc"),
        root,
        suite,
        "/issuers/rdfc",
        expires=iso(past),
        created=iso(past - timedelta(hours=1)),
    )
    response = await call(client, "GET", "/issuers/rdfc", suite, capability)
    await refused(response, 403, "has expired")


async def test_tampered_capability(client, root, suite):
    capability = await delegate(root_id("/issuers/rdfc"), root, suite, ISSUE)
    capability["invocationTarget"] = PUBLIC + "/issuers/rdfc"
    response = await call(client, "GET", "/issuers/rdfc", suite, capability)
    await refused(response, 403, "proof does not verify")


async def test_invoker_must_control_the_capability(client, root, suite):
    capability = await delegate(root_id("/issuers/rdfc"), root, suite, "/issuers/rdfc")
    response = await call(client, "GET", "/issuers/rdfc", Party(), capability)
    await refused(response, 403, "signer does not control")


async def test_signature_checks(client, root):
    capability = root_id("/issuers/rdfc")
    # the body is not the one the digest covers
    headers = sign("POST", ISSUE, root, capability, b"{}")
    response = await client.post(ISSUE, data=b'{"a": 1}', headers=headers)
    await refused(response, 401, "digest does not match")
    # another host
    response = await call(
        client, "GET", "/issuers/rdfc", root, capability, host="x.example"
    )
    await refused(response, 401, "host is not")
    # a signature over another path
    headers = sign("GET", "/issuers/jcs", root, capability)
    response = await client.get("/issuers/rdfc", headers=headers)
    await refused(response, 401, "signature does not verify")
    # an action other than the method's
    response = await call(
        client, "GET", "/issuers/rdfc", root, capability, action="write"
    )
    await refused(response, 403, 'action is not "read"')


async def test_instance_controller(root, suite):
    entries = [{"type": "issuer", "id": "rdfc", "controller": suite.did}]
    client = await client_for(root.did, entries)
    try:
        response = await call(
            client, "GET", "/issuers/rdfc", root, root_id("/issuers/rdfc")
        )
        await refused(response, 403, "signer does not control")
        response = await call(
            client, "GET", "/issuers/rdfc", suite, root_id("/issuers/rdfc")
        )
        assert response.status == 200
    finally:
        await client.close()


async def test_workflow_service_root(client, root):
    response = await call(client, "GET", "/workflows/none", root, root_id("/workflows"))
    assert response.status == 404


def test_openapi_names_the_zcap_scheme(root):
    app = web.Application()
    routes.register(app)
    doc = openapi.document(app, PUBLIC, oauth=False, required=True, zcaps=True)
    assert doc["components"]["securitySchemes"][openapi.ZCAP_SCHEME]["type"] == "http"
    operation = doc["paths"]["/issuers/{issuerId}/credentials/issue"]["post"]
    assert operation["security"] == [{openapi.ZCAP_SCHEME: []}]
