import base64
import json

import pytest

from w3c_vc_implementation.specs.did_resolution.v1_0.methods import MethodError, jwk
from w3c_vc_implementation.specs.did_resolution.v1_0.models import ResolutionOptions
from w3c_vc_implementation.specs.did_resolution.v1_0.resolver import resolve

CONTEXT = [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/suites/jws-2020/v1",
]

# The did:jwk spec's examples (section "Examples")
P256 = (
    "did:jwk:eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6ImFjYklRaXVNczNpOF91c3pFakoy"
    "dHBUdFJNNEVVM3l6OTFQSDZDZEgyVjAiLCJ5IjoiX0tjeUxqOXZXTXB0bm1LdG00NkdxRHo4d2Y3"
    "NEk1TEtncmwyR3pIM25TRSJ9"
)
X25519 = (
    "did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJYMjU1MTkiLCJ1c2UiOiJlbmMiLCJ4IjoiM3A3YmZY"
    "dDl3YlRUVzJIQzdPUTFOei1EUThoYmVHZE5yZngtRkctSUswOCJ9"
)

# The spec's example documents. In the P-256 example the authentication
# entry reads "did:jwk:$eyJ...#0", a leftover of the ${base64url-value}
# template; it is written here without the "$".
P256_DOCUMENT = {
    "@context": CONTEXT,
    "id": P256,
    "verificationMethod": [
        {
            "id": f"{P256}#0",
            "type": "JsonWebKey2020",
            "controller": P256,
            "publicKeyJwk": {
                "crv": "P-256",
                "kty": "EC",
                "x": "acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0",
                "y": "_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE",
            },
        }
    ],
    "assertionMethod": [f"{P256}#0"],
    "authentication": [f"{P256}#0"],
    "capabilityInvocation": [f"{P256}#0"],
    "capabilityDelegation": [f"{P256}#0"],
    "keyAgreement": [f"{P256}#0"],
}
X25519_DOCUMENT = {
    "@context": CONTEXT,
    "id": X25519,
    "verificationMethod": [
        {
            "id": f"{X25519}#0",
            "type": "JsonWebKey2020",
            "controller": X25519,
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "X25519",
                "use": "enc",
                "x": "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08",
            },
        }
    ],
    "keyAgreement": [f"{X25519}#0"],
}

# The RFC 8037 A.2 Ed25519 public key, with use "sig"
ED25519_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "use": "sig",
    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
}


def did_for(value) -> str:
    text = value if isinstance(value, (str, bytes)) else json.dumps(value)
    data = text if isinstance(text, bytes) else text.encode()
    return "did:jwk:" + base64.urlsafe_b64encode(data).rstrip(b"=").decode()


ED25519 = did_for(ED25519_JWK)
SIGNATURE_RELATIONSHIPS = [
    "assertionMethod",
    "authentication",
    "capabilityInvocation",
    "capabilityDelegation",
]


@pytest.mark.parametrize(
    "did, document", [(P256, P256_DOCUMENT), (X25519, X25519_DOCUMENT)]
)
def test_spec_examples(did, document):
    assert jwk.create_document(did) == document


def test_use_sig_has_no_key_agreement():
    document = jwk.create_document(ED25519)
    assert document["verificationMethod"][0]["publicKeyJwk"] == ED25519_JWK
    for relationship in SIGNATURE_RELATIONSHIPS:
        assert document[relationship] == [f"{ED25519}#0"]
    assert "keyAgreement" not in document


def test_kid_is_not_the_fragment():
    did = did_for({**ED25519_JWK, "kid": "key-1"})
    document = jwk.create_document(did)
    assert document["verificationMethod"][0]["id"] == f"{did}#0"


async def test_resolve():
    result = await resolve(P256, ResolutionOptions())
    assert result.error is None
    assert result.did_document == P256_DOCUMENT
    assert result.did_resolution_metadata.content_type == "application/did"
    assert result.to_json()["didDocumentMetadata"] == {}


async def test_version_time_is_accepted():
    options = ResolutionOptions.model_validate({"versionTime": "2024-01-01T00:00:00Z"})
    result = await resolve(ED25519, options)
    assert result.error is None


async def test_version_id_is_not_supported():
    options = ResolutionOptions.model_validate({"versionId": "1"})
    result = await resolve(ED25519, options)
    assert result.error.name == "FEATURE_NOT_SUPPORTED"


@pytest.mark.parametrize(
    "did",
    [
        P256 + "=",  # padding
        P256[:-1] + "+",  # not base64url
        P256[:-1] + "Q",  # non-zero trailing bits: not canonical
        "did:jwk:a",  # length mod 4 == 1
        did_for(b"\xff\xfe"),  # not UTF-8
        did_for("not json"),
        did_for("[1, 2]"),  # not an object
        did_for({"crv": "P-256", "x": "abc"}),  # no kty
        did_for({"kty": ""}),
        did_for({**ED25519_JWK, "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}),
        did_for({"kty": "oct", "k": "AAAA"}),
        did_for({"kty": "RSA", "n": "AQAB", "e": "AQAB", "p": "AQ"}),
        did_for({"kty": "AKP", "alg": "ML-DSA-44", "pub": "AA", "priv": "AA"}),
        "did:jwk:" + P256.split(":")[-1] + ":extra",
    ],
)
async def test_invalid_did(did):
    with pytest.raises(MethodError) as raised:
        jwk.create_document(did)
    assert raised.value.name == "INVALID_DID"
    result = await resolve(did, ResolutionOptions())
    assert result.error.name == "INVALID_DID"
