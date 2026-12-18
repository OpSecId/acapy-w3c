"""The public server's OpenAPI document and Swagger UI."""

import json

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from w3c_vc_implementation.common.config import Config
from w3c_vc_implementation.common.server import CONFIG_KEY
from w3c_vc_implementation.specs.did_resolution.v1_0 import routes as did_routes
from w3c_vc_implementation.specs.vcalm.v1_0 import openapi
from w3c_vc_implementation.specs.vcalm.v1_0 import routes as vcalm_routes

PUBLIC = "https://vc.example"
CLIENTS = [{"client_id": "suite", "client_secret_sha256": "00", "scopes": ["read:/"]}]
# The specification's coordinator endpoints (VCALM 3.6.8, 3.7) are not the
# agent's: see controllers/admin-console
COORDINATOR = {
    ("post", "/callbacks/{localCallbackId}"),
    ("get", "/interactions/{interactionId}"),
}


def make_app(**oauth2) -> web.Application:
    app = web.Application()
    app[CONFIG_KEY] = Config(
        host="127.0.0.1", port=8080, public_url=PUBLIC, oauth2=oauth2 or None
    )
    did_routes.register(app)
    vcalm_routes.register(app)
    return app


def test_every_route_is_described():
    app = make_app()
    described = set(openapi.operations()) | set(openapi.EXTRA)
    assert set(openapi.route_paths(app)) <= described
    doc = openapi.document(app, PUBLIC, oauth=False)
    routed = {(m, p) for p, item in doc["paths"].items() for m in item}
    assert routed == set(openapi.route_paths(app))


def test_every_specification_operation_is_routed():
    routed = set(openapi.route_paths(make_app()))
    assert set(openapi.operations()) - routed == COORDINATOR


def test_operations_are_the_specifications_under_their_instance():
    doc = openapi.document(make_app(), PUBLIC, oauth=False)
    issue = doc["paths"]["/issuers/{issuerId}/credentials/issue"]["post"]
    assert issue["operationId"] == "issueCredential"
    assert issue["parameters"][0]["name"] == "issuerId"
    verify = doc["paths"]["/verifiers/{verifierId}/credentials/verify"]["post"]
    assert verify["operationId"] == "verifyCredential"
    invite = doc["paths"][openapi.EXCHANGE + "/invite-request/response"]["post"]
    assert [p["name"] for p in invite["parameters"]] == [
        "localWorkflowId",
        "localExchangeId",
    ]
    assert doc["servers"] == [{"url": PUBLIC}]
    assert "/1.0/identifiers/{did}" in doc["paths"]


def test_references_resolve_within_the_document():
    doc = openapi.document(make_app(), PUBLIC, oauth=True)
    text = json.dumps(doc)
    assert "./components/" not in text

    def refs(node):
        if isinstance(node, dict):
            if isinstance(node.get("$ref"), str):
                yield node["$ref"]
            for value in node.values():
                yield from refs(value)
        elif isinstance(node, list):
            for item in node:
                yield from refs(item)

    for ref in refs(doc):
        assert ref.startswith("#/")
        found = doc
        for part in ref[2:].split("/"):
            found = found[part]


def test_security_follows_the_oauth2_configuration():
    app = make_app()
    issue = ("/issuers/{issuerId}/credentials/issue", "post")
    status_list = ("/statuses/{statusId}/status-lists/{id}", "get")

    def security(doc, path, method):
        return doc["paths"][path][method]["security"]

    doc = openapi.document(app, PUBLIC, oauth=False)
    assert "securitySchemes" not in doc["components"]
    assert security(doc, *issue) == []
    doc = openapi.document(app, PUBLIC, oauth=True, required=True)
    scheme = doc["components"]["securitySchemes"][openapi.SECURITY_SCHEME]
    assert scheme["flows"]["clientCredentials"]["tokenUrl"] == PUBLIC + "/oauth2/token"
    assert security(doc, *issue) == [{openapi.SECURITY_SCHEME: []}]
    # Open endpoints (status list credentials) need no token
    assert security(doc, *status_list) == []
    doc = openapi.document(app, PUBLIC, oauth=True, required=False)
    assert security(doc, *issue) == [{openapi.SECURITY_SCHEME: []}, {}]


@pytest.fixture
async def client():
    app = make_app(required=True, clients=CLIENTS)
    async with TestClient(TestServer(app)) as client:
        yield client


async def test_document_and_docs_are_served_without_a_token(client):
    response = await client.get("/openapi.json")
    assert response.status == 200
    doc = await response.json()
    assert doc["openapi"].startswith("3.")
    assert doc["components"]["securitySchemes"]
    response = await client.get("/docs")
    assert response.status == 200
    assert "swagger-ui-bundle.js" in await response.text()
    response = await client.get("/docs/static/swagger-ui-bundle.js")
    assert response.status == 200


def test_operations_are_tagged_with_their_service():
    doc = openapi.document(make_app(), PUBLIC, oauth=False)
    expected = {
        "/issuers/": "Issuer",
        "/statuses/": "Status",
        "/verifiers/": "Verifier",
        "/holders/": "Holder",
        "/workflows": "Workflows",
        "/oauth2/": "Authorization",
        "/.well-known/": "Authorization",
        "/1.0/identifiers/": "DID Resolution",
    }
    for path, item in doc["paths"].items():
        (tag,) = {name for prefix, name in expected.items() if path.startswith(prefix)}
        for operation in item.values():
            assert operation["tags"] == [tag], path
    assert [tag["name"] for tag in doc["tags"]] == [
        "Issuer",
        "Status",
        "Verifier",
        "Holder",
        "Workflows",
        "Authorization",
        "DID Resolution",
    ]


def test_long_summaries_are_shortened_and_kept_in_the_description():
    doc = openapi.document(make_app(), PUBLIC, oauth=False)
    specification = openapi.operations()
    shortened = {}
    for path, item in doc["paths"].items():
        for method, operation in item.items():
            if operation.get("operationId") in openapi.SUMMARIES:
                original = specification[(method, path)]["summary"].strip()
                assert operation["description"].startswith(original)
                shortened[operation["operationId"]] = operation["summary"]
    assert shortened == openapi.SUMMARIES
    invite = doc["paths"][openapi.EXCHANGE + "/invite-request/response"]["post"]
    assert invite["description"].endswith("/interactions/{interactionId} endpoint.")
