import hashlib

import pytest
from pyld.jsonld import JsonLdError

from w3c_vc_implementation.common import jsonld

VC = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "type": ["VerifiableCredential"],
    "issuer": "did:example:issuer",
    "credentialSubject": {"id": "did:example:subject"},
}


def test_every_bundled_context_loads():
    for url in jsonld.CONTEXT_FILES:
        remote = jsonld.document_loader(url)
        assert remote["documentUrl"] == url
        assert "@context" in remote["document"]


def test_unknown_context_is_never_fetched():
    with pytest.raises(JsonLdError):
        jsonld.document_loader("https://example.com/context")


def test_bundled_v2_context_is_the_published_bytes():
    # VCDM 2.0 test suite fixture digest of https://www.w3.org/ns/credentials/v2
    data = jsonld.context_bytes(jsonld.CREDENTIALS_V2)
    import base64

    assert (
        base64.b64encode(hashlib.sha384(data).digest()).decode()
        == "l/HrjlBCNWyAX91hr6LFV2Y3heB5Tcr6IeE4/Tje8YyzYBM8IhqjHWiWpr8+ZbYU"
    )


def test_canonize():
    nquads = jsonld.canonize(VC)
    assert "<https://www.w3.org/2018/credentials#issuer> <did:example:issuer>" in nquads


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["credentialSubject"].update(undefined="x"),
        lambda d: d["type"].append("UndefinedType"),
        lambda d: d.update(id="relative/id"),
        lambda d: (
            d["@context"].append({"@base": "https://base.example/"})
            or d["type"].append("Relative")
        ),
    ],
    ids=["undefined term", "undefined type", "relative id", "base"],
)
def test_safe_mode_refuses_data_loss(change):
    import copy

    document = copy.deepcopy(VC)
    change(document)
    with pytest.raises((jsonld.SafeModeError, JsonLdError)):
        jsonld.canonize(document)


def test_absolute_iri():
    assert jsonld.is_absolute_iri("did:example:1")
    assert jsonld.is_absolute_iri("_:b0")
    assert not jsonld.is_absolute_iri("https ://x")
    assert not jsonld.is_absolute_iri("relative")
