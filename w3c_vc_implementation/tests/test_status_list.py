"""Bitstring Status List v1.0 algorithms and the VCALM status service."""

import base64
import copy
import gzip

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from vcalm_instances import provision

from w3c_vc_implementation.common.problems import ProblemError
from w3c_vc_implementation.specs.vc_bitstring_status_list.v1_0 import algorithms
from w3c_vc_implementation.specs.vcalm.v1_0 import routes

# Bitstring Status List v1.0, Example 3: an all-zero 16KB list
EXAMPLE_ENCODED_LIST = (
    "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
)
LIST_URL = "https://example.com/credentials/status/3"


def entry(**extra):
    value = {
        "id": f"{LIST_URL}#94567",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "94567",
        "statusListCredential": LIST_URL,
    }
    value.update(extra)
    return value


def list_credential(encoded, purpose="revocation"):
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": LIST_URL,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": "did:example:12345",
        "credentialSubject": {
            "id": f"{LIST_URL}#list",
            "type": "BitstringStatusList",
            "statusPurpose": purpose,
            "encodedList": encoded,
        },
    }


def test_example_list_expands_to_16kb_of_zeros():
    bitstring = algorithms.expand_bitstring(EXAMPLE_ENCODED_LIST)
    assert len(bitstring) == 16 * 1024
    assert not any(bitstring)


def test_generation_sets_left_most_bit_for_index_zero():
    encoded = algorithms.generate_bitstring({0: 1, 9: 1})
    assert encoded.startswith("u") and "=" not in encoded
    bitstring = algorithms.expand_bitstring(encoded)
    assert bitstring[0] == 0x80
    assert bitstring[1] == 0x40
    assert algorithms.get_bits(bitstring, 0, 1) == 1
    assert algorithms.get_bits(bitstring, 1, 1) == 0


def test_multi_bit_status_values():
    encoded = algorithms.generate_bitstring({3: 2}, status_size=2)
    bitstring = algorithms.expand_bitstring(encoded)
    assert algorithms.get_bits(bitstring, 6, 2) == 2


@pytest.mark.parametrize(
    "bad",
    [
        {"statusListIndex": True},
        {"statusListIndex": "-1"},
        {"statusListIndex": "01"},
        {"statusPurpose": 1},
        {"type": "StatusList2021Entry"},
        {"statusListCredential": "not a url"},
        {"id": LIST_URL},
        {"statusSize": 0},
        {"statusSize": 2},
        {"statusSize": 1, "statusMessage": [{"status": "0x0", "message": "a"}]},
        {"statusReference": ["not a url"]},
    ],
)
def test_entry_must_statements(bad):
    assert algorithms.entry_problems(entry(**bad))


def test_valid_entry_has_no_problems():
    assert algorithms.entry_problems(entry()) == []
    messages = [{"status": f"0x{i}", "message": str(i)} for i in range(4)]
    assert algorithms.entry_problems(entry(statusSize=2, statusMessage=messages)) == []


def test_expansion_refuses_malformed_lists():
    for encoded in ("zabc", "u!!", "u" + base64.urlsafe_b64encode(b"x").decode()):
        with pytest.raises(ProblemError) as error:
            algorithms.expand_bitstring(encoded)
        assert error.value.name == "MALFORMED_VALUE_ERROR"


async def validate(credential, status_entry=None, verified=True):
    async def dereference(url):
        return credential

    async def verify(document):
        return verified, [] if verified else [{"detail": "bad proof"}]

    return await algorithms.validate(
        status_entry or entry(), dereference=dereference, verify=verify
    )


async def test_validate_reports_status():
    result = await validate(list_credential(EXAMPLE_ENCODED_LIST))
    assert result == {"status": 0, "purpose": "revocation", "valid": True}
    revoked = algorithms.generate_bitstring({94567: 1})
    result = await validate(list_credential(revoked))
    assert result == {"status": 1, "purpose": "revocation", "valid": False}


async def test_validate_message_purpose():
    messages = [
        {"status": "0x0", "message": "pending"},
        {"status": "0x1", "message": "ok"},
    ]
    encoded = algorithms.generate_bitstring({5: 1})
    credential = list_credential(encoded, purpose="message")
    credential["credentialSubject"]["statusSize"] = 1
    result = await validate(
        credential,
        entry(statusPurpose="message", statusListIndex="5", statusMessage=messages),
    )
    assert result["message"] == "ok"


@pytest.mark.parametrize(
    "case, error",
    [
        ("purpose", "STATUS_VERIFICATION_ERROR"),
        ("proof", "STATUS_VERIFICATION_ERROR"),
        ("short", "STATUS_LIST_LENGTH_ERROR"),
        ("range", "RANGE_ERROR"),
        ("type", "MALFORMED_VALUE_ERROR"),
    ],
)
async def test_validate_errors(case, error):
    credential = list_credential(EXAMPLE_ENCODED_LIST)
    status_entry = entry()
    verified = True
    if case == "purpose":
        credential["credentialSubject"]["statusPurpose"] = "suspension"
    elif case == "proof":
        verified = False
    elif case == "short":
        short = gzip.compress(bytes(1024), mtime=0)
        credential["credentialSubject"]["encodedList"] = "u" + base64.urlsafe_b64encode(
            short
        ).decode().rstrip("=")
    elif case == "range":
        status_entry = entry(statusListIndex="131072")
    elif case == "type":
        credential["type"] = ["VerifiableCredential"]
    with pytest.raises(ProblemError) as raised:
        await validate(credential, status_entry, verified)
    assert raised.value.name == error


async def test_retrieval_error():
    async def dereference(url):
        raise OSError("unreachable")

    async def verify(document):
        return True, []

    with pytest.raises(ProblemError) as raised:
        await algorithms.validate(entry(), dereference=dereference, verify=verify)
    assert raised.value.name == "STATUS_RETRIEVAL_ERROR"
    assert raised.value.type == (
        "https://www.w3.org/ns/credentials/status-list#STATUS_RETRIEVAL_ERROR"
    )


# The status service with the "status" issuer instance

CREDENTIAL = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "id": "urn:uuid:4f3b0f0e-8b7e-4a0e-9b39-3c3f2a1d2b10",
    "type": ["VerifiableCredential"],
    "credentialSubject": {"id": "did:example:subject"},
}


@pytest.fixture
async def client():
    app = web.Application()
    routes.register(app)
    await provision(app)
    async with TestClient(TestServer(app)) as client:
        yield client


async def issue(client, **extra):
    response = await client.get("/issuers/status")
    credential = copy.deepcopy(CREDENTIAL)
    credential["issuer"] = (await response.json())["issuer"]
    credential.update(extra)
    return await client.post(
        "/issuers/status/credentials/issue", json={"credential": credential}
    )


async def verify(client, vc):
    response = await client.post(
        "/verifiers/default/credentials/verify",
        json={"verifiableCredential": vc, "options": {"returnResults": True}},
    )
    return response.status, await response.json()


async def test_issue_with_status_then_revoke(client):
    response = await issue(client)
    assert response.status == 201
    vc = (await response.json())["verifiableCredential"]
    status_entry = vc["credentialStatus"]
    assert algorithms.entry_problems(status_entry) == []
    path = status_entry["statusListCredential"].removeprefix("http://localhost:8080")
    response = await client.get(path)
    assert response.status == 200
    published = await response.json()
    assert algorithms.list_credential_problems(published) == []
    assert "proof" in published

    status, body = await verify(client, vc)
    assert status == 200, body
    assert body["results"]["credentialStatus"][0]["result"]["valid"] is True

    update = {
        "credentialId": vc["id"],
        "credentialStatus": {
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
        },
        "status": True,
    }
    response = await client.post("/statuses/default/credentials/status", json=update)
    assert response.status == 200
    status, body = await verify(client, vc)
    assert status == 400
    assert body["problemDetails"][0]["type"].endswith("#STATUS_VERIFICATION_ERROR")

    # 2.1 revocation: "This status is not reversible."
    update["status"] = False
    response = await client.post("/statuses/default/credentials/status", json=update)
    assert response.status == 400


async def test_update_unknown_credential(client):
    response = await client.post(
        "/statuses/default/credentials/status",
        json={
            "credentialId": "urn:unknown",
            "credentialStatus": {
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
            },
            "status": True,
        },
    )
    assert response.status == 404


async def test_issue_refuses_malformed_status_entry(client):
    response = await issue(
        client,
        statusEntry={
            "type": "BitstringStatusListEntry",
            "statusListIndex": True,
            "statusListCredential": "https://example.com",
        },
    )
    # statusEntry is not a term of the v2 context: refused as non-conforming
    assert response.status == 400
    response = await issue(
        client,
        credentialStatus={
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": True,
            "statusListCredential": "https://example.com/status/1",
        },
    )
    assert response.status == 400
    assert "MALFORMED_VALUE_ERROR" in (await response.json())["detail"]


async def test_create_and_get_status_list(client):
    response = await client.post(
        "/statuses/default/status-lists", json={"statusPurpose": "suspension"}
    )
    assert response.status == 201
    body = await response.json()
    assert response.headers["Location"] == body["id"]
    assert body["verifiableCredential"]["credentialSubject"]["statusPurpose"] == (
        "suspension"
    )
    response = await client.get(body["id"].removeprefix("http://localhost:8080"))
    assert response.status == 200
    response = await client.get("/statuses/default/status-lists/missing")
    assert response.status == 404
    response = await client.post(
        "/statuses/default/status-lists",
        json={"statusPurpose": "revocation", "options": {"size": 8}},
    )
    assert response.status == 400
    response = await client.post("/statuses/nope/status-lists", json={})
    assert response.status == 404
