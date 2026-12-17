"""VCALM workflows, exchanges, interactions, holder and indexAllocator."""

import json
import uuid
from urllib.parse import urlsplit

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from jwcrypto import jwe, jwk

from acapy_w3c.specs.vcalm.v1_0 import routes
from acapy_w3c.specs.vcalm.v1_0.instances import DEFAULT_INDEX_ALLOCATOR
from acapy_w3c.specs.vcalm.v1_0.workflows import encryption, presentation_request

DOMAIN = "https://verifier.example"
DID_AUTH = {
    "type": "DIDAuthentication",
    "acceptedMethods": [{"method": "key"}],
    "acceptedCryptosuites": [{"cryptosuite": "eddsa-rdfc-2022"}],
}
VC_V2 = "https://www.w3.org/ns/credentials/v2"


@pytest.fixture
async def client():
    app = web.Application()
    routes.register(app)
    async with TestClient(TestServer(app)) as client:
        yield client


def path_of(response) -> str:
    return urlsplit(response.headers["Location"]).path


def did_auth_workflow(**step):
    return {
        "initialStep": "auth",
        "steps": {
            "auth": {
                "createChallenge": True,
                "verifiablePresentationRequest": {"query": [DID_AUTH], "domain": DOMAIN},
                **step,
            }
        },
    }


async def create_exchange(client, workflow, variables=None):
    created = await client.post("/workflows", json=workflow)
    assert created.status == 201, await created.text()
    exchange = await client.post(
        path_of(created) + "/exchanges", json={"variables": variables or {}}
    )
    assert exchange.status == 201, await exchange.text()
    return path_of(exchange)


async def signed_presentation(client, challenge, domain=DOMAIN, **presentation):
    created = await client.post(
        "/holders/default/presentations",
        json={
            "presentation": {
                "@context": [VC_V2],
                "type": ["VerifiablePresentation"],
                **presentation,
            },
            "options": {
                "proofPurpose": "authentication",
                "challenge": challenge,
                "domain": domain,
            },
        },
    )
    assert created.status == 201, await created.text()
    return (await created.json())["verifiablePresentation"]


@pytest.mark.parametrize(
    "body",
    [
        {"initialStep": "a"},
        {"initialStep": "a", "steps": []},
        {"initialStep": "b", "steps": {"a": {}}},
        {"initialStep": "a", "steps": {"a": {}}, "meter": "x"},
        {"initialStep": "a", "steps": {"a": {"nextStep": "b"}}},
        {"initialStep": "a", "steps": {"a": {"surprise": True}}},
        {"initialStep": "a", "steps": {"a": {"verifiablePresentationRequest": {}}}},
        {
            "initialStep": "a",
            "steps": {"a": {"verifiablePresentationRequest": {"query": []}}},
        },
        {
            "initialStep": "a",
            "steps": {
                "a": {
                    "verifiablePresentationRequest": {
                        "query": [{**DID_AUTH, "acceptedMethods": "key"}]
                    }
                }
            },
        },
        {
            "initialStep": "a",
            "steps": {
                "a": {
                    "verifiablePresentationRequest": {
                        "query": [
                            {
                                "type": "QueryByExample",
                                "credentialQuery": {"acceptedIssuers": ["not a url"]},
                            }
                        ]
                    }
                }
            },
        },
        {
            "initialStep": "a",
            "steps": {
                "a": {"stepTemplate": {"type": "jsonata", "template": "{}"}, "x": 1}
            },
        },
        {"initialStep": "a", "steps": {"a": {"issueRequests": [{"result": "x"}]}}},
        {"initialStep": "a", "steps": {"a": {"openId": {}}}},
        {
            "initialStep": "a",
            "steps": {
                "a": {
                    "verifiablePresentationRequest": {
                        "query": [{**DID_AUTH, "type": "DidAuthentication"}]
                    }
                }
            },
        },
        {"initialStep": "a", "steps": {"a": {"acceptedEncryption": True}}},
    ],
)
async def test_create_workflow_refusals(client, body):
    response = await client.post("/workflows", json=body)
    assert response.status == 400
    problem = await response.json()
    assert problem["type"] and problem["status"] == 400


async def test_workflow_configuration_and_exchange_state(client):
    workflow = {"id": f"urn:uuid:{uuid.uuid4()}", **did_auth_workflow()}
    created = await client.post("/workflows", json=workflow)
    assert created.status == 201
    again = await client.post("/workflows", json=workflow)
    assert again.status == 400
    configuration = await (await client.get(path_of(created))).json()
    assert configuration == workflow

    missing = await client.post("/workflows/urn%3Auuid%3Anone/exchanges", json={})
    assert missing.status == 404
    refused = await client.post(path_of(created) + "/exchanges", json={"openId": {}})
    assert refused.status == 400
    past = await client.post(
        path_of(created) + "/exchanges", json={"expires": "2000-01-01T00:00:00Z"}
    )
    assert past.status == 400

    exchange = path_of(
        await client.post(path_of(created) + "/exchanges", json={"variables": {}})
    )
    state = await (await client.get(exchange)).json()
    assert state["id"] == exchange.rsplit("/", 1)[-1]
    assert state["sequence"] == 0 and state["state"] == "pending"
    assert state["step"] == "auth"
    protocols = await (await client.get(exchange + "/protocols")).json()
    assert protocols["protocols"]["vcapi"].endswith(exchange)


async def test_did_authentication_exchange(client):
    exchange = await create_exchange(client, did_auth_workflow())
    started = await client.post(exchange, json={})
    assert started.status == 200
    vpr = (await started.json())["verifiablePresentationRequest"]
    assert vpr["query"] == [DID_AUTH] and vpr["domain"] == DOMAIN
    current = await (await client.get(exchange + "/request")).json()
    assert current["verifiablePresentationRequest"]["challenge"] == vpr["challenge"]

    presentation = await signed_presentation(client, vpr["challenge"])
    answered = await client.post(exchange, json={"verifiablePresentation": presentation})
    assert answered.status == 200, await answered.text()
    assert await answered.json() == {}
    state = await (await client.get(exchange)).json()
    assert state["state"] == "complete"
    results = state["variables"]["results"]["auth"]
    assert results["verifiablePresentation"]["holder"] == presentation["holder"]
    closed = await client.post(exchange, json={})
    assert closed.status == 400
    empty = await (await client.get(exchange + "/request")).json()
    assert empty == {"verifiablePresentationRequest": {}}


async def test_refused_response_sets_last_error(client):
    exchange = await create_exchange(client, did_auth_workflow())
    await client.post(exchange, json={})
    presentation = await signed_presentation(client, "another-challenge")
    refused = await client.post(exchange, json={"verifiablePresentation": presentation})
    assert refused.status == 400
    state = await (await client.get(exchange)).json()
    assert state["state"] == "active"
    assert state["lastError"]["type"].startswith("https://")


async def test_did_authentication_response_checks(client):
    workflow = did_auth_workflow()
    workflow["steps"]["auth"]["verifiablePresentationRequest"]["query"] = [
        {**DID_AUTH, "acceptedMethods": [{"method": "web"}]}
    ]
    exchange = await create_exchange(client, workflow)
    vpr = (await (await client.post(exchange, json={})).json())[
        "verifiablePresentationRequest"
    ]
    presentation = await signed_presentation(client, vpr["challenge"])
    refused = await client.post(exchange, json={"verifiablePresentation": presentation})
    assert refused.status == 400
    assert "did:web" in (await refused.json())["detail"]


async def test_unknown_message_properties_are_refused(client):
    exchange = await create_exchange(client, did_auth_workflow())
    response = await client.post(exchange, json={"surprise": 1})
    assert response.status == 400


async def test_encrypted_response(client):
    exchange = await create_exchange(
        client, did_auth_workflow(acceptedEncryption={"required": True})
    )
    vpr = (await (await client.post(exchange, json={})).json())[
        "verifiablePresentationRequest"
    ]
    encrypted = vpr["acceptedEncryption"]
    assert encrypted["required"] is True
    public = encrypted["jwks"][0]
    assert public["kty"] == "EC" and "d" not in public
    presentation = await signed_presentation(client, vpr["challenge"])

    plain = await client.post(exchange, json={"verifiablePresentation": presentation})
    assert plain.status == 400

    token = jwe.JWE(
        json.dumps(presentation).encode(),
        json.dumps({"alg": "ECDH-ES", "enc": "A128GCM", "kid": public["kid"]}),
    )
    token.add_recipient(jwk.JWK(**public))
    envelope = {
        "@context": [VC_V2],
        "type": "EnvelopedVerifiablePresentation",
        "id": encryption.JWT_DATA_URL + token.serialize(compact=True),
    }
    answered = await client.post(exchange, json={"verifiablePresentation": envelope})
    assert answered.status == 200, await answered.text()
    state = await (await client.get(exchange)).json()
    assert "encryptionKey" not in state and state["state"] == "complete"


async def test_issue_after_did_authentication(client):
    template = (
        '{"credential": {"@context": ["https://www.w3.org/ns/credentials/v2"],'
        ' "type": ["VerifiableCredential"],'
        ' "credentialSubject": {"id": results.auth.verifiablePresentation.holder,'
        ' "name": name}}}'
    )
    workflow = did_auth_workflow(nextStep="deliver")
    workflow["steps"]["deliver"] = {
        "issueRequests": [{"credentialTemplateId": "t1", "result": "issued"}]
    }
    workflow["credentialTemplates"] = [
        {"id": "t1", "type": "jsonata", "template": template}
    ]
    exchange = await create_exchange(client, workflow, {"name": "Alice"})
    vpr = (await (await client.post(exchange, json={})).json())[
        "verifiablePresentationRequest"
    ]
    presentation = await signed_presentation(client, vpr["challenge"])
    answered = await client.post(exchange, json={"verifiablePresentation": presentation})
    assert answered.status == 200, await answered.text()
    delivered = (await answered.json())["verifiablePresentation"]
    credential = delivered["verifiableCredential"][0]
    assert credential["credentialSubject"] == {
        "id": presentation["holder"],
        "name": "Alice",
    }
    assert credential["issuer"].startswith("did:key:") and "proof" in credential
    state = await (await client.get(exchange)).json()
    assert state["state"] == "complete" and state["step"] == "deliver"
    assert state["variables"]["issued"] == credential


async def test_step_template(client):
    workflow = {
        "initialStep": "auth",
        "steps": {
            "auth": {
                "stepTemplate": {
                    "type": "jsonata",
                    "template": '{"createChallenge": true,'
                    ' "verifiablePresentationRequest": request}',
                }
            }
        },
    }
    request = {"query": [DID_AUTH], "domain": DOMAIN}
    exchange = await create_exchange(client, workflow, {"request": request})
    vpr = (await (await client.post(exchange, json={})).json())[
        "verifiablePresentationRequest"
    ]
    assert vpr["query"] == [DID_AUTH] and vpr["challenge"]

    broken = await create_exchange(client, workflow, {"request": {"query": []}})
    refused = await client.post(broken, json={})
    assert refused.status == 400


async def test_step_without_request(client):
    workflow = {
        "initialStep": "offer",
        "steps": {
            "offer": {
                "verifiablePresentation": {
                    "@context": [VC_V2],
                    "type": ["VerifiablePresentation"],
                },
                "redirectUrl": "https://coordinator.example/done",
            }
        },
    }
    exchange = await create_exchange(client, workflow)
    request = await (await client.get(exchange + "/request")).json()
    assert request == {"verifiablePresentationRequest": {}}
    message = await (await client.post(exchange, json={})).json()
    assert message["redirectUrl"] == "https://coordinator.example/done"
    assert message["verifiablePresentation"]["type"] == ["VerifiablePresentation"]


async def test_presentation_schema(client):
    schema = {
        "type": "JsonSchema",
        "jsonSchema": {"type": "object", "required": ["verifiableCredential"]},
    }
    exchange = await create_exchange(client, did_auth_workflow(presentationSchema=schema))
    vpr = (await (await client.post(exchange, json={})).json())[
        "verifiablePresentationRequest"
    ]
    presentation = await signed_presentation(client, vpr["challenge"])
    refused = await client.post(exchange, json={"verifiablePresentation": presentation})
    assert refused.status == 400
    assert "presentationSchema" in (await refused.json())["detail"]


async def test_invite_request_response(client):
    exchange = await create_exchange(client, did_auth_workflow())
    url = exchange + "/invite-request/response"
    refused = await client.post(url, json={"purpose": "no url"})
    assert refused.status == 400
    body = {"url": "https://website.example/checkout/1", "purpose": "Checkout"}
    assert (await client.post(url, json=body)).status == 200
    state = await (await client.get(exchange)).json()
    assert state["variables"]["results"]["auth"]["inviteRequest"] == {
        "inviteResponse": body
    }


async def test_interaction_url(client):
    exchange = await create_exchange(client, did_auth_workflow())
    refused = await client.post("/interactions", json={"exchange": "https://x.example/"})
    assert refused.status == 400
    created = await client.post(
        "/interactions", json={"exchange": "http://localhost:8080" + exchange}
    )
    assert created.status == 201, await created.text()
    url = urlsplit((await created.json())["interactionUrl"])
    assert url.query == "iuv=1"
    found = await client.get(
        url.path + "?" + url.query, headers={"Accept": "application/json"}
    )
    protocols = (await found.json())["protocols"]
    assert protocols["vcapi"].endswith(exchange)
    page = await client.get(url.path + "?iuv=1", headers={"Accept": "x/unknown"})
    assert page.status == 200 and page.content_type == "text/html"
    missing = await client.get(url.path, headers={"Accept": "application/json"})
    assert missing.status == 400


async def test_callback_endpoint(client):
    refused = await client.post("/callbacks/abc", json={"event": {}})
    assert refused.status == 400
    body = {"event": {"data": {"exchangeId": "https://x.example/exchanges/1"}}}
    assert (await client.post("/callbacks/abc", json=body)).status == 200


async def test_holder_presentations(client):
    presentation = await signed_presentation(client, "c1", id="urn:uuid:p1")
    assert presentation["proof"]["challenge"] == "c1"
    listed = await (await client.get("/holders/default/presentations")).json()
    assert presentation in listed
    found = await client.get("/holders/default/presentations/urn:uuid:p1")
    assert await found.json() == presentation
    deleted = await client.delete("/holders/default/presentations/urn:uuid:p1")
    assert deleted.status == 202
    gone = await client.get("/holders/default/presentations/urn:uuid:p1")
    assert gone.status == 404
    unknown = await client.post(
        "/holders/default/presentations",
        json={"presentation": {}, "options": {"surprise": 1}},
    )
    assert unknown.status == 400
    assert (await unknown.json())["type"].endswith("#UNKNOWN_OPTION_PROVIDED")
    derive = await client.post(
        "/holders/default/credentials/derive", json={"verifiableCredential": {}}
    )
    assert derive.status == 400
    assert (await client.get("/holders/none/presentations")).status == 404


async def test_index_allocator(client):
    described = await (await client.get("/issuers/status")).json()
    credential_id = f"urn:uuid:{uuid.uuid4()}"
    issued = await client.post(
        "/issuers/status/credentials/issue",
        json={
            "credential": {
                "@context": [VC_V2],
                "type": ["VerifiableCredential"],
                "issuer": described["issuer"],
                "credentialSubject": {"id": "did:example:subject"},
            },
            "options": {"credentialId": credential_id},
        },
    )
    assert issued.status == 201, await issued.text()
    status = (await issued.json())["verifiableCredential"]["credentialStatus"]
    body = {"credentialId": credential_id, "credentialStatus": status, "status": False}
    other = await client.post(
        "/statuses/default/credentials/status",
        json={**body, "indexAllocator": f"urn:uuid:{uuid.uuid4()}"},
    )
    assert other.status == 400
    same = await client.post(
        "/statuses/default/credentials/status",
        json={**body, "indexAllocator": DEFAULT_INDEX_ALLOCATOR},
    )
    assert same.status == 200


def test_example_value_in_a_list():
    credential = {"credentialSubject": {"degree": ["BSc", "MSc"]}}
    assert presentation_request.subject_matches({"degree": "MSc"}, credential)
    assert not presentation_request.subject_matches({"degree": "PhD"}, credential)
