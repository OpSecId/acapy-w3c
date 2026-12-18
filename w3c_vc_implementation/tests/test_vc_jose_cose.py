import base64
import copy
import json
from pathlib import Path

import cbor2
import pytest

from w3c_vc_implementation.specs.vc_jose_cose import cli
from w3c_vc_implementation.specs.vc_jose_cose.v1_0 import (
    cose,
    envelope,
    jose,
    media_types,
    sd_jwt,
)
from w3c_vc_implementation.specs.vc_jose_cose.v1_0.key_discovery import (
    KeyDiscoveryError,
    check_iss,
    discover_key,
)
from w3c_vc_implementation.specs.vc_jose_cose.v1_0.keys import (
    KeyError_,
    load_verification_method,
    read_verification_method,
)
from w3c_vc_implementation.specs.vc_jose_cose.v1_0.validation import SecuringError

VECTORS = Path(__file__).parent / "vectors" / "vc-jose-cose"
CRED, PRES = media_types.CREDENTIAL, media_types.PRESENTATION


def text(name):
    return (VECTORS / name).read_text().strip()


def load(name):
    return json.loads(text(name))


def key(name):
    return read_verification_method(str(VECTORS / f"vm-{name}.json"))


def public(method):
    """The same method without its private key, as a verifier knows it."""
    return load_verification_method(
        {
            "id": method.id,
            "controller": method.controller,
            "type": "JsonWebKey",
            "publicKeyJwk": method.public_jwk,
        }
    )


def decode_part(token, index):
    return json.loads(jose.b64url_decode(token.split("~")[0].split(".")[index]))


@pytest.fixture
def credential():
    return load("credential-minimal.json")


@pytest.fixture
def presentation(credential):
    secured = jose.secure_with_jose(credential, key("p256"), CRED)
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "verifiableCredential": [
            {
                "@context": "https://www.w3.org/ns/credentials/v2",
                "id": envelope.to_data_url(media_types.VC_JWT, secured),
                "type": "EnvelopedVerifiableCredential",
            }
        ],
    }


# Keys


@pytest.mark.parametrize(
    ("name", "algorithm"),
    [("p256", "ES256"), ("p384", "ES384"), ("p521", "ES512"), ("ed25519", "EdDSA")],
)
def test_key_algorithm(name, algorithm):
    assert key(name).algorithm == algorithm


def test_key_ids_include_thumbprint():
    method = key("p256")
    ids = method.key_ids()
    assert method.id in ids
    assert method.public_jwk["kid"] in ids
    assert method.jwk.thumbprint() in ids


def test_public_key_jwk_with_private_part_refused():
    data = load("vm-p256.json")
    data["publicKeyJwk"] = data["secretKeyJwk"]
    with pytest.raises(KeyError_):
        load_verification_method(data)


def test_type_must_be_json_web_key():
    """4.2: the verification method type MUST be JsonWebKey."""
    data = load("vm-p256.json")
    data["type"] = "Multikey"
    with pytest.raises(KeyError_):
        load_verification_method(data)


# Key discovery (4.1)


def test_discover_key_by_kid():
    p256, p384 = key("p256"), key("p384")
    assert discover_key(p384.id, [p256, p384]) is p384
    assert discover_key(p384.id.encode(), [p256, p384]) is p384


def test_discover_key_unknown_kid():
    with pytest.raises(KeyDiscoveryError):
        discover_key("https://example.issuer/other#key", [key("p256")])


def test_no_kid_did_url_key_refused():
    """4.1.1: kid MUST be present when the key is expressed as a DID URL."""
    with pytest.raises(KeyDiscoveryError):
        discover_key(None, [key("did-ed25519")])
    assert discover_key(None, [key("ed25519")]).id == key("ed25519").id


def test_check_iss():
    """4.1.2: iss, if present, MUST match issuer or issuer.id."""
    check_iss("https://a.example", {"issuer": "https://a.example"})
    check_iss("https://a.example", {"issuer": {"id": "https://a.example"}})
    check_iss(None, {"issuer": "https://a.example"})
    with pytest.raises(KeyDiscoveryError):
        check_iss("https://b.example", {"issuer": "https://a.example"})


# JOSE (3.1)


@pytest.mark.parametrize("name", ["p256", "p384", "p521", "ed25519"])
def test_jose_round_trip(credential, name):
    method = key(name)
    token = jose.secure_with_jose(credential, method, CRED)
    header = decode_part(token, 0)
    assert header == {
        "alg": method.algorithm,
        "kid": method.id,
        "typ": "vc+jwt",
        "cty": "vc",
    }
    assert decode_part(token, 1) == credential
    result = jose.verify_jose(token, [public(method)], CRED)
    assert result.verified, result.errors
    assert result.document == credential


def test_jose_presentation_round_trip(presentation):
    token = jose.secure_with_jose(presentation, key("p384"), PRES)
    assert decode_part(token, 0)["typ"] == "vp+jwt"
    result = jose.verify_jose(token, [key("p384"), key("p256")], PRES)
    assert result.verified, result.errors
    assert not result.warnings


def test_jose_presentation_unknown_issuer_warns(presentation):
    token = jose.secure_with_jose(presentation, key("p384"), PRES)
    result = jose.verify_jose(token, [key("p384")], PRES)
    assert result.verified
    assert result.warnings


def test_jose_suite_vectors():
    assert jose.verify_jose(
        text("credential-jose-minimal.txt"), [key("p256")], CRED
    ).verified
    assert jose.verify_jose(
        text("credential-issuer-match-signed.txt"), [key("ed25519")], CRED
    ).verified


def test_jose_bad_signature():
    result = jose.verify_jose(
        text("credential-jose-bad-signature.txt"), [key("ed25519")], CRED
    )
    assert not result.verified


def test_jose_tampered(credential):
    token = jose.secure_with_jose(credential, key("p256"), CRED)
    header, _, signature = token.split(".")
    tampered = dict(credential, issuer="https://other.example")
    payload = jose.b64url(json.dumps(tampered).encode())
    assert not jose.verify_jose(
        f"{header}.{payload}.{signature}", [key("p256")], CRED
    ).verified


def test_jose_vc_vp_claims_refused(credential):
    """3.1.3: the JWT claim names vc and vp MUST NOT be present."""
    result = jose.verify_jose(
        text("credential-jose-vc-vp-claims.txt"), [key("ed25519")], CRED
    )
    assert not result.verified
    with pytest.raises(SecuringError):
        jose.secure_with_jose(dict(credential, vc={}), key("p256"), CRED)


def test_jose_wrong_typ_refused(credential):
    token = jose.secure_with_jose(credential, key("p256"), CRED)
    assert not jose.verify_jose(token, [key("p256")], PRES).verified


def test_jose_alg_none_refused(credential):
    header = jose.b64url(json.dumps({"alg": "none"}).encode())
    payload = jose.b64url(json.dumps(credential).encode())
    assert not jose.verify_jose(f"{header}.{payload}.", [key("p256")], CRED).verified


def test_jose_alg_must_match_key(credential):
    token = jose.secure_with_jose(credential, key("p256"), CRED)
    header = decode_part(token, 0)
    header["alg"] = "ES384"
    _, payload, signature = token.split(".")
    forged = f"{jose.b64url(json.dumps(header).encode())}.{payload}.{signature}"
    assert not jose.verify_jose(forged, [key("p256")], CRED).verified


def test_jose_iss_mismatch(credential):
    """4.1.2: iss MUST match the issuer."""
    method = key("p256")
    claims = dict(credential, iss="https://other.example")
    header = jose.protected_header(media_types.SECURING[(media_types.JOSE, CRED)], method)
    token = jose.encode_jws(header, json.dumps(claims).encode(), method)
    assert not jose.verify_jose(token, [method], CRED).verified


def test_jose_registered_claims_removed(credential):
    """5.4: claims not understood are ignored; the JWT claims are not in the document."""
    method = key("p256")
    claims = dict(credential, iss=credential["issuer"], iat=1700000000)
    header = jose.protected_header(media_types.SECURING[(media_types.JOSE, CRED)], method)
    token = jose.encode_jws(header, json.dumps(claims).encode(), method)
    result = jose.verify_jose(token, [method], CRED)
    assert result.verified, result.errors
    assert result.document == credential


def test_jose_unsecured_refused(credential):
    assert not jose.verify_jose(json.dumps(credential), [key("p256")], CRED).verified


def test_presentation_credential_not_enveloped(presentation, credential):
    """3.1.2: credentials in presentations MUST use EnvelopedVerifiableCredential."""
    presentation["verifiableCredential"] = [credential]
    with pytest.raises(SecuringError):
        jose.secure_with_jose(presentation, key("p256"), PRES)


def test_presentation_bad_enveloped_credential(presentation):
    presentation["verifiableCredential"][0]["id"] = "data:application/vc+jwt,not-a-jwt"
    token = jose.secure_with_jose(presentation, key("p384"), PRES)
    assert not jose.verify_jose(token, [key("p384")], PRES).verified


def test_presentation_tampered_enveloped_credential(presentation):
    url = presentation["verifiableCredential"][0]["id"]
    head, payload, signature = url.split(",", 1)[1].split(".")
    tampered = jose.b64url(b'{"issuer":"https://other.example"}')
    presentation["verifiableCredential"][0]["id"] = (
        f"data:application/vc+jwt,{head}.{tampered}.{signature}"
    )
    token = jose.secure_with_jose(presentation, key("p384"), PRES)
    assert not jose.verify_jose(token, [key("p384"), key("p256")], PRES).verified


# SD-JWT (3.2)


def test_parse_path():
    assert sd_jwt.parse_path("credentialSubject.phoneNumbers[0]") == [
        "credentialSubject",
        "phoneNumbers",
        0,
    ]
    assert sd_jwt.parse_path("/credentialSubject/a~1b") == ["credentialSubject", "a/b"]
    with pytest.raises(SecuringError):
        sd_jwt.parse_path("a..b")


def test_sd_jwt_nested_round_trip():
    document = load("credential-nested-selective.json")
    paths = [
        "credentialSubject.address.street",
        "credentialSubject.address.city",
        "credentialSubject.phoneNumbers[0]",
    ]
    token = sd_jwt.secure_with_sd_jwt(document, key("p521"), CRED, paths)
    assert token.endswith("~")
    parts = token.split("~")
    assert len(parts) == 5
    header, payload = decode_part(token, 0), decode_part(token, 1)
    assert header["typ"] == "vc+sd-jwt"
    assert header["cty"] == "vc"
    assert payload["_sd_alg"] == "sha-256"
    assert "street" not in payload["credentialSubject"]["address"]
    assert len(payload["credentialSubject"]["address"]["_sd"]) == 2
    assert set(payload["credentialSubject"]["phoneNumbers"][0]) == {"..."}
    result = sd_jwt.verify_sd_jwt(token, [public(key("p521"))], CRED)
    assert result.verified, result.errors
    assert result.document == document


def test_sd_jwt_withheld_disclosure():
    document = load("credential-nested-selective.json")
    paths = ["credentialSubject.address.street", "credentialSubject.phoneNumbers[0]"]
    token = sd_jwt.secure_with_sd_jwt(document, key("p521"), CRED, paths)
    jwt, *disclosures, _ = token.split("~")
    street = next(
        d for d in disclosures if "street" in json.dumps(sd_jwt.decode_disclosure(d))
    )
    rest = [d for d in disclosures if d != street]
    result = sd_jwt.verify_sd_jwt("~".join([jwt, *rest]) + "~", [key("p521")], CRED)
    assert result.verified, result.errors
    assert "street" not in result.document["credentialSubject"]["address"]
    expected = copy.deepcopy(document)
    del expected["credentialSubject"]["address"]["street"]
    assert result.document == expected


def test_sd_jwt_parent_and_child_disclosable():
    document = load("credential-nested-selective.json")
    paths = ["credentialSubject.address", "credentialSubject.address.city"]
    token = sd_jwt.secure_with_sd_jwt(document, key("p256"), CRED, paths)
    result = sd_jwt.verify_sd_jwt(token, [key("p256")], CRED)
    assert result.verified, result.errors
    assert result.document == document


def test_sd_jwt_presentation_round_trip(presentation):
    presentation["holder"] = "did:example:holder"
    token = sd_jwt.secure_with_sd_jwt(
        presentation, key("p384"), PRES, ["holder", "verifiableCredential[0]"]
    )
    assert decode_part(token, 0)["typ"] == "vp+sd-jwt"
    result = sd_jwt.verify_sd_jwt(token, [key("p384"), key("p256")], PRES)
    assert result.verified, result.errors
    assert result.document == presentation


@pytest.mark.parametrize("path", ["@context", "type", "credentialSchema"])
def test_sd_jwt_not_disclosable(credential, path):
    """3.2.1: @context, type, credentialSchema, ... SHOULD NOT be disclosable."""
    with pytest.raises(SecuringError):
        sd_jwt.secure_with_sd_jwt(credential, key("p256"), CRED, [path])


def test_sd_jwt_missing_path(credential):
    with pytest.raises(SecuringError):
        sd_jwt.secure_with_sd_jwt(
            credential, key("p256"), CRED, ["credentialSubject.nope"]
        )


def test_sd_jwt_suite_vectors():
    for name, method in [
        ("credential-sdjwt-selective.txt", "p384"),
        ("credential-sdjwt-nested.txt", "p521"),
    ]:
        result = sd_jwt.verify_sd_jwt(text(name), [key(method)], CRED)
        assert result.verified, (name, result.errors)
    result = sd_jwt.verify_sd_jwt(
        text("presentation-sdjwt-selective.txt"), [key("p384")], PRES
    )
    assert result.verified, result.errors


def test_sd_jwt_unreferenced_disclosure(credential):
    token = sd_jwt.secure_with_sd_jwt(credential, key("p256"), CRED, [])
    extra = jose.b64url(json.dumps(["salt", "name", "value"]).encode())
    assert not sd_jwt.verify_sd_jwt(token + extra + "~", [key("p256")], CRED).verified


def test_sd_jwt_duplicate_disclosure(credential):
    token = sd_jwt.secure_with_sd_jwt(
        credential, key("p256"), CRED, ["credentialSubject.degree"]
    )
    disclosure = token.split("~")[1]
    assert not sd_jwt.verify_sd_jwt(
        token + disclosure + "~", [key("p256")], CRED
    ).verified


def test_sd_jwt_key_binding_refused(credential):
    token = sd_jwt.secure_with_sd_jwt(credential, key("p256"), CRED, [])
    assert not sd_jwt.verify_sd_jwt(token + "a.b.c", [key("p256")], CRED).verified


def test_sd_jwt_typ_mismatch(credential):
    token = jose.secure_with_jose(credential, key("p256"), CRED)
    assert not sd_jwt.verify_sd_jwt(token + "~", [key("p256")], CRED).verified


# COSE (3.3)


@pytest.mark.parametrize("name", ["p256", "p384", "p521", "ed25519", "did-ed25519"])
def test_cose_round_trip(credential, name):
    method = key(name)
    message = cose.secure_with_cose(credential, method, CRED)
    tag = cbor2.loads(message)
    assert tag.tag == 18
    protected = cbor2.loads(tag.value[0])
    assert protected[cose.TYP] == "application/vc+cose"
    assert protected[cose.CONTENT_TYPE] == "application/vc"
    assert protected[cose.KID] == method.id.encode()
    result = cose.verify_cose(message, [public(method)], CRED)
    assert result.verified, result.errors
    assert result.document == credential
    text_result = cose.verify_cose(base64.b64encode(message).decode(), [method], CRED)
    assert text_result.verified


def test_cose_presentation_round_trip(presentation, credential):
    secured = cose.secure_with_cose(credential, key("p256"), CRED)
    presentation["verifiableCredential"].append(
        {
            "@context": "https://www.w3.org/ns/credentials/v2",
            "id": envelope.to_data_url(media_types.VC_COSE, secured),
            "type": "EnvelopedVerifiableCredential",
        }
    )
    assert ";base64," in presentation["verifiableCredential"][1]["id"]
    message = cose.secure_with_cose(presentation, key("p384"), PRES)
    result = cose.verify_cose(message, [key("p384"), key("p256")], PRES)
    assert result.verified, result.errors
    assert not result.warnings


def test_cose_suite_vector():
    result = cose.verify_cose(text("credential-cose-minimal.txt"), [key("p256")], CRED)
    assert result.verified, result.errors


def test_cose_not_base64():
    assert not cose.verify_cose(
        text("credential-cose-minimal-not-base64.txt"), [key("p256")], CRED
    ).verified


def test_cose_bad_media_type():
    result = cose.verify_cose(
        text("credential-cose-bad-media-type.txt"), [key("p384")], CRED
    )
    assert not result.verified
    assert "typ" in result.errors[0]


def test_cose_presentation_bad_credential():
    result = cose.verify_cose(
        text("presentation-cose-bad-credential.txt"), [key("p256")], PRES
    )
    assert not result.verified


def test_cose_tampered(credential):
    message = cose.secure_with_cose(credential, key("p256"), CRED)
    tag = cbor2.loads(message)
    protected, unprotected, _, signature = tag.value
    payload = json.dumps(dict(credential, issuer="https://other.example")).encode()
    forged = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]))
    assert not cose.verify_cose(forged, [key("p256")], CRED).verified


def test_cose_crit_refused(credential):
    method = key("p256")
    protected = cbor2.dumps({cose.ALG: -7, cose.CRIT: [99], 99: 1})
    payload = json.dumps(credential).encode()
    from w3c_vc_implementation.specs.vc_jose_cose.v1_0.keys import sign

    signature = sign(method, "ES256", cose.sig_structure(protected, payload))
    message = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))
    assert not cose.verify_cose(message, [method], CRED).verified


def test_decode_base64():
    assert cose.decode_base64("AQID") == b"\x01\x02\x03"
    assert cose.decode_base64("AQI") == b"\x01\x02"
    assert cose.decode_base64("_-8") == b"\xff\xef"
    with pytest.raises(SecuringError):
        cose.decode_base64("not base64!")


def test_cose_data_url_must_be_base64(credential):
    """3.3.1: COSE credentials in presentations MUST be base64 (RFC 2397)."""
    with pytest.raises(SecuringError):
        envelope.secured_credential("data:application/vc+cose,abc")


# CLI


def run_cli(tmp_path, *args):
    output = tmp_path / "out.json"
    assert cli.main([*args, "--output", str(output)]) == 0
    return json.loads(output.read_text())


def test_cli_issue_and_verify(tmp_path):
    for feature, suffix in [
        ("credential_jose", "jwt"),
        ("credential_sdjwt", "sdjwt"),
        ("credential_cose", "cose"),
    ]:
        issued = run_cli(
            tmp_path,
            "issue",
            "--input",
            str(VECTORS / "credential-minimal.json"),
            "--key",
            str(VECTORS / "vm-p256.json"),
            "--feature",
            feature,
        )
        assert issued["result"] == "success", issued
        token = tmp_path / f"token.{suffix}"
        token.write_text(issued["data"])
        verified = run_cli(
            tmp_path,
            "verify",
            "--input",
            str(token),
            "--key",
            str(VECTORS / "vm-p256.json"),
            "--feature",
            feature,
        )
        assert verified["result"] == "success", verified
        assert verified["data"] == load("credential-minimal.json")


def test_cli_issue_sd(tmp_path):
    issued = run_cli(
        tmp_path,
        "issue",
        "--input",
        str(VECTORS / "credential-nested-selective.json"),
        "--key",
        str(VECTORS / "vm-p521.json"),
        "--feature",
        "credential_sdjwt",
        "--sd",
        '["credentialSubject.address.street"]',
    )
    assert issued["result"] == "success"
    assert issued["data"].count("~") == 2


def test_cli_verify_failure(tmp_path):
    result = run_cli(
        tmp_path,
        "verify",
        "--input",
        str(VECTORS / "credential-minimal.json"),
        "--key",
        str(VECTORS / "vm-ed25519.json"),
        "--feature",
        "credential_jose",
    )
    assert result["result"] == "failure"
    assert result["data"]["errors"]


def test_cli_issue_without_secret_key(tmp_path):
    data = load("vm-p256.json")
    del data["secretKeyJwk"]
    path = tmp_path / "vm.json"
    path.write_text(json.dumps(data))
    result = run_cli(
        tmp_path,
        "issue",
        "--input",
        str(VECTORS / "credential-minimal.json"),
        "--key",
        str(path),
        "--feature",
        "credential_jose",
    )
    assert result["result"] == "failure"
