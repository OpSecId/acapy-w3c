import copy
from datetime import datetime, timezone

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from vcalm_instances import provision

from w3c_vc_implementation.specs.vc_data_model import versions
from w3c_vc_implementation.specs.vc_data_model.v1_1.validation import (
    credential_problems,
    parse_datetime,
    presentation_problems,
)
from w3c_vc_implementation.specs.vc_data_model.v2_0 import verification
from w3c_vc_implementation.specs.vc_data_model.v2_0.validation import (
    presentation_problems as v2_presentation_problems,
)
from w3c_vc_implementation.specs.vcalm.v1_0 import routes

V1 = "https://www.w3.org/2018/credentials/v1"
VC = {
    "@context": [V1],
    "id": "urn:uuid:86294362-4254-4f36-854f-3952fe42555d",
    "type": ["VerifiableCredential"],
    "issuer": "did:example:issuer",
    "issuanceDate": "2020-03-16T22:37:26.544Z",
    "credentialSubject": {"id": "did:example:subject"},
}
VP = {"@context": [V1], "type": ["VerifiablePresentation"]}


def changed(document, **values):
    result = copy.deepcopy(document)
    for key, value in values.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = value
    return result


def paths(problems):
    return [p["path"] for p in problems]


# Conforming documents


def test_conforming_credential():
    assert credential_problems(VC) == []
    assert (
        credential_problems(
            changed(
                VC,
                issuer={"id": "did:example:issuer", "name": "Issuer"},
                expirationDate="2030-01-01T00:00:00Z",
                credentialStatus={"id": "https://status.example/1#3", "type": "X"},
                credentialSchema={"id": "https://schema.example/1", "type": "X"},
                refreshService={"id": "https://refresh.example/1", "type": "X"},
                termsOfUse={"type": "IssuerPolicy"},
                evidence=[{"type": "DocumentVerification"}],
            )
        )
        == []
    )


def test_conforming_presentation():
    assert presentation_problems(VP) == []
    assert presentation_problems(changed(VP, verifiableCredential=[VC])) == []


def test_dates_without_timezone():
    """[XMLSCHEMA11-2] dateTime: the timezone is optional; read as UTC."""
    assert credential_problems(changed(VC, issuanceDate="2020-03-16T22:37:26")) == []
    assert parse_datetime("2020-03-16T22:37:26") == datetime(
        2020, 3, 16, 22, 37, 26, tzinfo=timezone.utc
    )


def test_undefined_terms_are_not_refused():
    """v1.1 does not require every term to be defined (unlike v2.0)."""
    assert credential_problems(changed(VC, undefinedTerm="value")) == []


# One test per statement (4. Basic Concepts, 5. Advanced Concepts)


@pytest.mark.parametrize(
    "changes, path",
    [
        # 4.1 "MUST include a @context property"
        ({"@context": None}, "@context"),
        # 4.1 "the first item is a URI with the value .../2018/credentials/v1"
        ({"@context": ["https://www.w3.org/ns/credentials/v2", V1]}, "@context"),
        # 4.1 "Subsequent items ... MUST ... be composed of ... URIs or objects"
        ({"@context": [V1, 42]}, "@context[1]"),
        ({"@context": [V1, "not a uri"]}, "@context[1]"),
        ({"@context": [V1, "https://unknown.example/context"]}, "@context[1]"),
        # 4.2 "The value of the id property MUST be a single URI."
        ({"id": "not a uri"}, "id"),
        ({"id": ["urn:a", "urn:b"]}, "id"),
        # 4.3 "MUST have a type property"; VerifiableCredential
        ({"type": None}, "type"),
        ({"type": ["ExampleCredential"]}, "type"),
        # 4.4 "MUST have a credentialSubject property"
        ({"credentialSubject": None}, "credentialSubject"),
        ({"credentialSubject": {"id": "not a uri"}}, "credentialSubject.id"),
        # 4.5 "MUST have an issuer property", a URI or an object with an id
        ({"issuer": None}, "issuer"),
        ({"issuer": "not a uri"}, "issuer"),
        ({"issuer": {"name": "No id"}}, "issuer.id"),
        # 4.6 "MUST have an issuanceDate property", an [XMLSCHEMA11-2] date-time
        ({"issuanceDate": None}, "issuanceDate"),
        ({"issuanceDate": "2020-03-16"}, "issuanceDate"),
        ({"issuanceDate": 1584398246}, "issuanceDate"),
        # 4.8 expirationDate "MUST be a string value of an [XMLSCHEMA11-2] date-time"
        ({"expirationDate": "tomorrow"}, "expirationDate"),
        # 4.9 credentialStatus: "id property, which MUST be a URI" and a type
        ({"credentialStatus": {"type": "X"}}, "credentialStatus[0].id"),
        (
            {"credentialStatus": {"id": "https://status.example/1"}},
            "credentialStatus.type",
        ),
        # 5.4 "Each credentialSchema MUST specify its type ... and an id"
        ({"credentialSchema": {"type": "X"}}, "credentialSchema[0].id"),
        (
            {"credentialSchema": {"id": "https://schema.example/1"}},
            "credentialSchema.type",
        ),
        # 5.5 "Each refreshService value MUST specify its type ... and its id"
        ({"refreshService": {"type": "X"}}, "refreshService[0].id"),
        # 5.6 "Each termsOfUse value MUST specify its type"
        ({"termsOfUse": {"id": "https://policy.example/1"}}, "termsOfUse.type"),
        # 5.7 "Each evidence scheme is identified by its type."
        ({"evidence": [{"id": "https://evidence.example/1"}]}, "evidence[0].type"),
    ],
)
def test_credential_problems(changes, path):
    problems = credential_problems(changed(VC, **changes))
    assert path in paths(problems), problems
    assert all(p["title"] == "MALFORMED_VALUE_ERROR" for p in problems)


def test_redefined_term_is_an_error():
    """5.3.1: "MUST produce an error when a JSON-LD context redefines any term"."""
    redefined = {"VerifiableCredential": "https://other.example/VerifiableCredential"}
    document = changed(VC, **{"@context": [V1, redefined]})
    assert paths(credential_problems(document)) == ["@context"]


@pytest.mark.parametrize(
    "changes, path",
    [
        ({"@context": None}, "@context"),
        ({"type": ["VerifiableCredential"]}, "type"),
        ({"holder": "not a uri"}, "holder"),
        ({"verifiableCredential": []}, "verifiableCredential"),
        ({"verifiableCredential": ["urn:a"]}, "verifiableCredential[0]"),
        (
            {"verifiableCredential": [changed(VC, issuanceDate=None)]},
            "verifiableCredential[0].issuanceDate",
        ),
        ({"termsOfUse": {}}, "termsOfUse.type"),
    ],
)
def test_presentation_problems(changes, path):
    problems = presentation_problems(changed(VP, **changes))
    assert path in paths(problems), problems


# Version selection


def test_version_of():
    assert versions.version_of(VC) == "1.1"
    assert (
        versions.version_of({"@context": ["https://www.w3.org/ns/credentials/v2"]})
        == "2.0"
    )
    assert (
        versions.version_of({"@context": "https://www.w3.org/2018/credentials/v1"})
        == "1.1"
    )
    assert versions.version_of("not a document") == "2.0"


def test_other_documents_keep_v2_errors():
    problems = versions.credential_problems({"@context": ["https://example.org/ctx"]})
    assert any(
        "the first item is not https://www.w3.org/ns/credentials/v2" in p["detail"]
        for p in problems
    )


def test_v2_presentation_checks_v1_1_credentials_by_their_version():
    presented = changed(VC, issuanceDate=None)
    problems = v2_presentation_problems(
        {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "verifiableCredential": [presented],
        },
        json_ld=False,
    )
    assert paths(problems) == ["verifiableCredential[0].issuanceDate"]


# Verification


def test_validity_period_v1_1():
    """4.6: issuanceDate is when the credential becomes valid; 4.8:
    expirationDate when it ceases to be valid."""
    now = datetime(2025, 1, 1, tzinfo=timezone.utc)
    result = verification.Result(status=True)
    verification.check_validity_period(
        changed(VC, issuanceDate="2026-01-01T00:00:00Z"), result, now
    )
    assert not result.status
    assert result.results["issuanceDate"]["verified"] is False
    result = verification.Result(status=True)
    verification.check_validity_period(
        changed(VC, expirationDate="2024-01-01T00:00:00Z"), result, now
    )
    assert not result.status
    assert result.results["expirationDate"]["verified"] is False
    result = verification.Result(status=True)
    verification.check_validity_period(
        changed(VC, expirationDate="2030-01-01T00:00:00"), result, now
    )
    assert result.status
    assert set(result.results) == {"issuanceDate", "expirationDate"}


async def test_presented_v1_1_credential_needs_a_proof():
    """4.7: a credential needs a proof to be verifiable; v1.1 has no
    self-asserted credential secured by the presentation."""
    presented = changed(VC, issuer="did:example:holder")
    result = await verification.verify_presented(
        presented,
        "did:example:holder",
        verification.Result(status=True),
        None,
        None,
        None,
    )
    assert not result.status


# VCALM issuer and verifier


@pytest.fixture
async def client():
    app = web.Application()
    routes.register(app)
    await provision(app)
    async with TestClient(TestServer(app)) as client:
        yield client


async def issue_v1_1(client, instance, **extra):
    response = await client.get(f"/issuers/{instance}")
    credential = changed(VC, issuer=(await response.json())["issuer"], **extra)
    return await client.post(
        f"/issuers/{instance}/credentials/issue", json={"credential": credential}
    )


@pytest.mark.parametrize(
    "instance, context",
    [
        ("rdfc", "https://w3id.org/security/data-integrity/v2"),
        ("jcs", "https://w3id.org/security/data-integrity/v2"),
        ("multi", "https://w3id.org/security/data-integrity/v2"),
        ("ed25519-2020", "https://w3id.org/security/suites/ed25519-2020/v1"),
    ],
)
async def test_issue_and_verify_v1_1(client, instance, context):
    response = await issue_v1_1(client, instance)
    body = await response.json()
    assert response.status == 201, body
    vc = body["verifiableCredential"]
    # VC Data Integrity 2.4.2 Context Injection
    assert vc["@context"] == [V1, context]
    assert vc["issuanceDate"] == VC["issuanceDate"]
    response = await client.post(
        "/verifiers/default/credentials/verify",
        json={"verifiableCredential": vc, "options": {"returnResults": True}},
    )
    body = await response.json()
    assert response.status == 200, body
    assert body["verified"] is True
    vc["credentialSubject"]["id"] = "did:example:mallory"
    response = await client.post(
        "/verifiers/default/credentials/verify", json={"verifiableCredential": vc}
    )
    assert response.status == 400


async def test_issue_v1_1_with_data_integrity_context(client):
    """A context that already maps DataIntegrityProof is not added twice."""
    context = [V1, "https://w3id.org/security/data-integrity/v2"]
    response = await issue_v1_1(client, "rdfc", **{"@context": context})
    body = await response.json()
    assert response.status == 201, body
    assert body["verifiableCredential"]["@context"] == context


async def test_issue_v1_1_refusals(client):
    response = await issue_v1_1(client, "rdfc", issuanceDate=None)
    assert response.status == 400
    assert "issuanceDate" in (await response.json())["detail"]
    # Bitstring Status List entries need a VC Data Model v2.0 credential
    response = await issue_v1_1(client, "status")
    assert response.status == 400
    assert "v2.0" in (await response.json())["detail"]


async def test_verify_unsecured_v1_1_presentation(client):
    response = await issue_v1_1(client, "rdfc")
    vc = (await response.json())["verifiableCredential"]
    presentation = changed(VP, verifiableCredential=[vc])
    response = await client.post(
        "/verifiers/default/presentations/verify",
        json={"presentation": presentation},
    )
    body = await response.json()
    assert response.status == 200, body
    assert body["verified"] is True


async def test_verify_signed_v1_1_presentation(client):
    from aries_askar import Key, KeyAlg

    from w3c_vc_implementation.specs.vc_data_integrity.v1_0 import algorithms
    from w3c_vc_implementation.specs.vc_di_eddsa.v1_0.algorithms import (
        Ed25519Signer,
        did_key,
    )

    response = await issue_v1_1(client, "rdfc")
    vc = (await response.json())["verifiableCredential"]
    key = Key.generate(KeyAlg.ED25519)
    holder, method = did_key(key)
    rdfc = algorithms.CRYPTOSUITES["eddsa-rdfc-2022"]
    presentation = algorithms.inject_context(
        changed(VP, holder=holder, verifiableCredential=[vc]), rdfc
    )
    options = algorithms.proof_options(
        rdfc,
        created="2025-01-01T00:00:00Z",
        verificationMethod=method,
        proofPurpose="authentication",
        challenge="abc",
    )
    signed = await algorithms.add_proof(
        presentation, rdfc, options, Ed25519Signer(key, method)
    )
    result, credentials = await verification.verify_presentation(signed, challenge="abc")
    assert result.status, result.errors
    assert [c.status for c in credentials] == [True]
    signed["verifiableCredential"][0]["issuanceDate"] = "2021-01-01T00:00:00Z"
    result, _ = await verification.verify_presentation(signed, challenge="abc")
    assert not result.status
