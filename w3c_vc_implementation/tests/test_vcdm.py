import copy

import pytest

from w3c_vc_implementation.specs.vc_data_model.v2_0.validation import (
    credential_problems,
    presentation_problems,
)

VC = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "type": ["VerifiableCredential"],
    "issuer": "did:example:issuer",
    "credentialSubject": {"id": "did:example:subject"},
}
VP = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "type": ["VerifiablePresentation"],
}


def changed(document, **values):
    result = copy.deepcopy(document)
    for key, value in values.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = value
    return result


def test_conforming_credential():
    assert credential_problems(VC) == []
    assert (
        credential_problems(
            changed(
                VC,
                validFrom="2020-01-01T00:00:00.123+01:00",
                validUntil="2030-01-01T00:00:00Z",
                name=[{"@value": "x", "@language": "en", "@direction": "ltr"}],
            )
        )
        == []
    )


@pytest.mark.parametrize(
    "values",
    [
        {"@context": None},
        {"@context": ["https://www.w3.org/ns/credentials/examples/v2"]},
        {"@context": ["https://www.w3.org/ns/credentials/v2", 12]},
        {"@context": ["https://www.w3.org/ns/credentials/v2", "https ://x"]},
        {"id": ["urn:uuid:1", "urn:uuid:2"]},
        {"id": "not a url"},
        {"type": None},
        {"type": ["Other"]},
        {"type": ["VerifiableCredential", "Undefined"]},
        {"issuer": None},
        {"issuer": "fake-issuer"},
        {"issuer": {"name": "x"}},
        {"credentialSubject": None},
        {"credentialSubject": {}},
        {"credentialSubject": [{"id": "did:example:1"}, {}]},
        {"validFrom": "2020-01-01"},
        {"validFrom": "2030-01-01T00:00:00Z", "validUntil": "2020-01-01T00:00:00Z"},
        {"credentialStatus": {"id": "did:example:status"}},
        {"credentialSchema": {"type": "JsonSchema"}},
        {"evidence": [{"id": "urn:uuid:1"}]},
        {"name": {"@value": "x", "extra": 1}},
        {"relatedResource": [{"id": "https://www.w3.org/ns/credentials/v2"}]},
        {
            "relatedResource": [
                {"id": "https://www.w3.org/ns/credentials/v2", "digestSRI": "sha384-AAAA"}
            ]
        },
    ],
)
def test_non_conforming_credentials(values):
    assert credential_problems(changed(VC, **values))


def test_related_resource_digests():
    assert (
        credential_problems(
            changed(
                VC,
                relatedResource=[
                    {
                        "id": "https://www.w3.org/ns/credentials/v2",
                        "digestSRI": "sha384-l/HrjlBCNWyAX91hr6LFV2Y3heB5Tcr6IeE4/Tje8YyzYBM8IhqjHWiWpr8+ZbYU",
                        "digestMultibase": "uWZVc7WaX1h4D8rJVb-vlMIqxaEKEb1tYbX8fet7JJzQ",
                    }
                ],
            )
        )
        == []
    )


def test_presentations():
    assert presentation_problems(VP) == []
    assert presentation_problems(changed(VP, holder={"id": "did:example:holder"})) == []
    assert presentation_problems(changed(VP, holder="z6Mk"))
    assert presentation_problems(changed(VP, verifiableCredential=["eyJ"]))
    assert presentation_problems(changed(VP, type=["Other"]))
    assert presentation_problems(
        changed(
            VP,
            verifiableCredential=[
                {
                    "@context": "https://www.w3.org/ns/credentials/v2",
                    "type": "EnvelopedVerifiableCredential",
                    "id": "not-data",
                }
            ],
        )
    )
