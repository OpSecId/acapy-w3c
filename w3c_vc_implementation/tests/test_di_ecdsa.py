import copy
import json
from pathlib import Path

import base58
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aries_askar import Key, KeyAlg
from vcalm_instances import provision

from w3c_vc_implementation.common import jsonld, multikey
from w3c_vc_implementation.common.multikey import KeySigner
from w3c_vc_implementation.specs.vc_data_integrity.v1_0 import algorithms
from w3c_vc_implementation.specs.vc_di_ecdsa.v1_0 import selective_disclosure as sd
from w3c_vc_implementation.specs.vc_di_ecdsa.v1_0.cryptosuites import (
    ecdsa_jcs_2019,
    ecdsa_rdfc_2019,
    ecdsa_sd_2023,
)
from w3c_vc_implementation.specs.vcalm.v1_0 import routes

VECTORS = Path(__file__).parent / "vectors" / "vc-di-ecdsa"
SD = VECTORS / "ecdsa-sd-2023" / "employ"
CITIZENSHIP_V4RC1 = "https://w3id.org/citizenship/v4rc1"

# Multicodec headers of P-256 and P-384 secret keys (p256-priv, p384-priv)
SECRET_HEADERS = {b"\x86\x26": KeyAlg.P256, b"\x87\x26": KeyAlg.P384}

# (module, vector directory, file suffix)
FULL = [
    (ecdsa_rdfc_2019, "ecdsa-rdfc-2019-p256", "ECDSAP256"),
    (ecdsa_rdfc_2019, "ecdsa-rdfc-2019-p384", "ECDSAP384"),
    (ecdsa_jcs_2019, "ecdsa-jcs-2019-p256", "JCSECDSAP256"),
    (ecdsa_jcs_2019, "ecdsa-jcs-2019-p384", "JCSECDSAP384"),
]


def load(path):
    return json.loads((VECTORS / path).read_text())


def signer_from(pair: dict) -> KeySigner:
    """A signer for a spec key pair, as its did:key verification method."""
    secret = base58.b58decode(pair["secretKeyMultibase"][1:])
    key = Key.from_secret_bytes(SECRET_HEADERS[secret[:2]], secret[2:])
    assert multikey.public_key_multibase(key) == pair["publicKeyMultibase"]
    return KeySigner(key, multikey.did_key(key)[1])


@pytest.fixture
def citizenship_context(monkeypatch):
    """The context the ecdsa-sd-2023 vectors use, for these tests only."""
    context = json.loads((VECTORS / "citizenship-v4rc1.jsonld").read_text())
    known = jsonld.known_context
    monkeypatch.setattr(
        jsonld,
        "known_context",
        lambda url: copy.deepcopy(context) if url == CITIZENSHIP_V4RC1 else known(url),
    )


def split(signed: dict) -> tuple[dict, dict]:
    document = {k: v for k, v in signed.items() if k != "proof"}
    options = {k: v for k, v in signed["proof"].items() if k != "proofValue"}
    return document, options


# ecdsa-rdfc-2019 and ecdsa-jcs-2019


@pytest.mark.parametrize("module, directory, suffix", FULL)
async def test_spec_vectors(module, directory, suffix):
    signed = load(f"{directory}/signed{suffix}.json")
    document, options = split(signed)
    key_type = "P-384" if suffix.endswith("384") else "P-256"
    transformed = module.transformation(document, options)
    assert transformed == (VECTORS / directory / f"canonDoc{suffix}.txt").read_text()
    config = (
        module.proof_configuration(document, options)
        if module is ecdsa_rdfc_2019
        else module.proof_configuration({**options, "@context": document["@context"]})
    )
    assert config == (VECTORS / directory / f"proofCanon{suffix}.txt").read_text()
    combined = (VECTORS / directory / f"combinedHash{suffix}.txt").read_text().strip()
    assert module.hashing(transformed, config, key_type).hex() == combined
    result = await algorithms.verify_proof(
        "application/vc", signed, expected_proof_purpose="assertionMethod"
    )
    assert result.verified, result.errors


@pytest.mark.parametrize("module, directory, suffix", FULL)
async def test_create_and_verify(module, directory, suffix):
    pair = load("p384KeyPair.json" if suffix.endswith("384") else "p256KeyPair.json")
    signer = signer_from(pair)
    document, options = split(load(f"{directory}/signed{suffix}.json"))
    options.pop("@context", None)
    options["verificationMethod"] = signer.verification_method
    secured = await algorithms.add_proof(
        document, algorithms.CRYPTOSUITES[module.CRYPTOSUITE], options, signer
    )
    size = 96 if suffix.endswith("384") else 64
    assert len(base58.b58decode(secured["proof"]["proofValue"][1:])) == size
    result = await algorithms.verify_proof(
        "application/vc", secured, expected_proof_purpose="assertionMethod"
    )
    assert result.verified, result.errors
    secured["credentialSubject"]["changed"] = True
    result = await algorithms.verify_proof(
        "application/vc", secured, expected_proof_purpose="assertionMethod"
    )
    assert not result.verified


@pytest.mark.parametrize("module, directory, suffix", FULL)
@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(proofValue="z" + "1" * 80),
        lambda p: p.update(proofValue="u" + "A" * 80),
        lambda p: p.update(cryptosuite="ecdsa-other"),
        lambda p: p.update(created="not a date"),
        lambda p: p.update(verificationMethod="did:example:nowhere#key"),
    ],
)
async def test_changed_proof_fails(module, directory, suffix, change):
    signed = load(f"{directory}/signed{suffix}.json")
    change(signed["proof"])
    result = await algorithms.verify_proof(
        "application/vc", signed, expected_proof_purpose="assertionMethod"
    )
    assert not result.verified


async def test_jcs_proof_context_must_start_the_document_context():
    signed = load("ecdsa-jcs-2019-p256/signedJCSECDSAP256.json")
    signed["proof"]["@context"] = ["https://www.w3.org/ns/credentials/examples/v2"]
    result = await algorithms.verify_proof("application/vc", signed)
    assert not result.verified


async def test_ed25519_signer_is_refused():
    key = Key.generate(KeyAlg.ED25519)
    signer = KeySigner(key, multikey.did_key(key)[1])
    document, options = split(load("ecdsa-rdfc-2019-p256/signedECDSAP256.json"))
    with pytest.raises(algorithms.ProblemError) as error:
        await ecdsa_rdfc_2019.create_proof(document, options, signer)
    assert error.value.name == "PROOF_GENERATION_ERROR"


async def test_ed25519_verification_method_is_refused():
    """2.1.1 Multikey: an ECDSA proof with an Ed25519 key does not verify."""
    key = Key.generate(KeyAlg.ED25519)
    signed = load("ecdsa-rdfc-2019-p256/signedECDSAP256.json")
    signed["proof"]["verificationMethod"] = multikey.did_key(key)[1]
    result = await algorithms.verify_proof("application/vc", signed)
    assert not result.verified
    assert result.errors[0]["title"] == "INVALID_VERIFICATION_METHOD"


def test_multikey_needs_compressed_points():
    key = Key.generate(KeyAlg.P256)
    compressed = multikey.multikey_bytes("P-256", key.get_public_bytes())
    assert multikey.decode_multikey(compressed)[0] == "P-256"
    # an uncompressed point (0x04 || x || y) under the same header
    jwk = json.loads(key.get_jwk_public())
    x = sd.b64url_decode(jwk["x"])
    y = sd.b64url_decode(jwk["y"])
    assert multikey.decode_multikey(b"\x80\x24\x04" + x + y) is None


# ecdsa-sd-2023


def sd_options():
    options = load("ecdsa-sd-2023/employ/addProofConfig.json")
    options.pop("@context")
    return options


async def test_sd_base_proof_vectors(citizenship_context):
    document = load("employmentAuth.json")
    hmac_key = bytes.fromhex(load("ecdsa-sd-2023/SDKeyMaterial.json")["hmacKeyString"])
    options = {**sd_options(), "mandatoryPointers": load("employMandatory.json")}
    transformed = ecdsa_sd_2023.base_proof_transformation(document, options, hmac_key)
    expected = load("ecdsa-sd-2023/employ/addBaseTransform.json")
    assert list(transformed.mandatory.items()) == [
        tuple(x) for x in expected["mandatory"]["value"]
    ]
    assert list(transformed.non_mandatory.items()) == [
        tuple(x) for x in expected["nonMandatory"]["value"]
    ]
    config = ecdsa_sd_2023.base_proof_configuration(sd_options(), document)
    assert config == (SD / "addProofConfigCanon.txt").read_text()
    hashes = ecdsa_sd_2023.base_proof_hashing(transformed, config)
    expected = load("ecdsa-sd-2023/employ/addHashData.json")
    assert hashes.proof_hash.hex() == expected["proofHash"]
    assert hashes.mandatory_hash.hex() == expected["mandatoryHash"]
    base = ecdsa_sd_2023.parse_base_proof_value(
        load("ecdsa-sd-2023/employ/addSignedSDBase.json")["proof"]["proofValue"]
    )
    assert base.hmac_key == hmac_key
    assert base.mandatory_pointers == ["/issuer"]
    assert len(base.signatures) == len(transformed.non_mandatory)


async def test_sd_derived_proof_vectors(citizenship_context):
    signed = load("ecdsa-sd-2023/employ/addSignedSDBase.json")
    derived = await ecdsa_sd_2023.add_derived_proof(signed, load("employSelective.json"))
    expected = load("ecdsa-sd-2023/employ/derivedRevealDocument.json")
    assert derived == expected
    result = await algorithms.verify_proof(
        "application/vc", derived, expected_proof_purpose="assertionMethod"
    )
    assert result.verified, result.errors


async def test_sd_verify_refusals(citizenship_context):
    signed = load("ecdsa-sd-2023/employ/addSignedSDBase.json")
    # a base proof is not verified
    result = await algorithms.verify_proof("application/vc", signed)
    assert not result.verified
    assert "derived proof" in result.errors[0]["detail"]
    derived = load("ecdsa-sd-2023/employ/derivedRevealDocument.json")
    changed = copy.deepcopy(derived)
    changed["validFrom"] = "2020-01-01T00:00:00Z"
    assert not (await algorithms.verify_proof("application/vc", changed)).verified
    # a disclosed claim removed: one signature more than non-mandatory N-Quads
    removed = copy.deepcopy(derived)
    del removed["credentialSubject"]["birthCountry"]
    result = await algorithms.verify_proof("application/vc", removed)
    assert not result.verified
    assert "signatures for" in result.errors[0]["detail"]
    # the proofValue not multibase base64url
    changed = copy.deepcopy(derived)
    changed["proof"]["proofValue"] = "z" + changed["proof"]["proofValue"][1:]
    assert not (await algorithms.verify_proof("application/vc", changed)).verified


async def test_sd_create_derive_verify():
    base_pair = load("ecdsa-sd-2023/SDKeyMaterial.json")["baseKeyPair"]
    signer = signer_from(base_pair)
    document = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2",
        ],
        "type": ["VerifiableCredential", "ExampleCredential"],
        "issuer": signer.verification_method.split("#")[0],
        "credentialSubject": {
            "id": "did:example:subject",
            "name": "Alice",
            "degrees": [{"name": "BSc"}, {"name": "MSc"}, {"name": "PhD"}],
        },
    }
    options = {
        "type": "DataIntegrityProof",
        "cryptosuite": "ecdsa-sd-2023",
        "created": "2026-12-11T00:00:00Z",
        "verificationMethod": signer.verification_method,
        "proofPurpose": "assertionMethod",
        "mandatoryPointers": ["/issuer"],
    }
    secured = await algorithms.add_proof(
        document, algorithms.CRYPTOSUITES["ecdsa-sd-2023"], options, signer
    )
    assert "mandatoryPointers" not in secured["proof"]
    assert secured["proof"]["proofValue"].startswith("u2V0A")
    derived = await ecdsa_sd_2023.add_derived_proof(
        secured, ["/credentialSubject/degrees/1"]
    )
    assert derived["credentialSubject"] == {
        "id": "did:example:subject",
        "degrees": [{"name": "MSc"}],
    }
    result = await algorithms.verify_proof(
        "application/vc", derived, expected_proof_purpose="assertionMethod"
    )
    assert result.verified, result.errors
    # a pointer that matches nothing
    with pytest.raises(algorithms.ProblemError):
        await ecdsa_sd_2023.add_derived_proof(secured, ["/credentialSubject/nothing"])


async def test_sd_needs_a_p256_key():
    signer = signer_from(load("p384KeyPair.json"))
    options = {**sd_options(), "verificationMethod": signer.verification_method}
    with pytest.raises(algorithms.ProblemError) as error:
        await ecdsa_sd_2023.create_base_proof(
            load("ecdsa-sd-2023/employ/derivedUnsignedReveal.json"), options, signer
        )
    assert error.value.name == "PROOF_GENERATION_ERROR"


def test_json_pointers():
    assert sd.json_pointer_to_paths("/a~1b/c~0d/0/e") == ["a/b", "c~d", 0, "e"]
    assert sd.json_pointer_to_paths("") == []
    with pytest.raises(sd.PointerError):
        sd.json_pointer_to_paths("a/b")
    document = {
        "@context": "https://www.w3.org/ns/credentials/v2",
        "id": "urn:a",
        "type": "T",
        "list": [{"id": "_:b1", "v": 1}, {"v": 2}, {"type": "X", "v": 3}],
    }
    assert sd.select_json_ld(["/list/2/v", "/list/0"], document) == {
        "@context": "https://www.w3.org/ns/credentials/v2",
        "id": "urn:a",
        "type": "T",
        "list": [{"id": "_:b1", "v": 1}, {"type": "X", "v": 3}],
    }
    assert sd.select_json_ld([], document) is None


def test_label_maps():
    label_map = {
        "c14n0": "u" + sd.b64url(b"\x01" * 32),
        "c14n1": "u" + sd.b64url(b"\x02" * 32),
    }
    compressed = ecdsa_sd_2023.compress_label_map(label_map)
    assert compressed == {0: b"\x01" * 32, 1: b"\x02" * 32}
    assert ecdsa_sd_2023.decompress_label_map(compressed) == label_map


# VCALM issuer instances


@pytest.fixture
async def client():
    app = web.Application()
    routes.register(app)
    await provision(app)
    async with TestClient(TestServer(app)) as client:
        yield client


async def issue(client, instance, options=None):
    response = await client.get(f"/issuers/{instance}")
    credential = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2",
        ],
        "type": ["VerifiableCredential", "ExampleCredential"],
        "issuer": (await response.json())["issuer"],
        "credentialSubject": {"id": "did:example:subject", "name": "Alice"},
    }
    body = {"credential": credential}
    if options is not None:
        body["options"] = options
    return await client.post(f"/issuers/{instance}/credentials/issue", json=body)


@pytest.mark.parametrize(
    "instance, prefix",
    [
        ("ecdsa-rdfc-p256", "did:key:zDn"),
        ("ecdsa-rdfc-p384", "did:key:z82"),
        ("ecdsa-jcs-p256", "did:key:zDn"),
        ("ecdsa-jcs-p384", "did:key:z82"),
    ],
)
async def test_vcalm_ecdsa_issuers(client, instance, prefix):
    response = await issue(client, instance)
    assert response.status == 201, await response.text()
    vc = (await response.json())["verifiableCredential"]
    assert vc["issuer"].startswith(prefix)
    response = await client.post(
        "/verifiers/default/credentials/verify", json={"verifiableCredential": vc}
    )
    assert response.status == 200, await response.text()


async def test_vcalm_ecdsa_sd_issuer(client):
    response = await issue(client, "ecdsa-sd", {"mandatoryPointers": ["/issuer"]})
    assert response.status == 201, await response.text()
    vc = (await response.json())["verifiableCredential"]
    assert vc["proof"]["cryptosuite"] == "ecdsa-sd-2023"
    # a base proof is for holders, not verifiers
    response = await client.post(
        "/verifiers/default/credentials/verify", json={"verifiableCredential": vc}
    )
    assert response.status == 400
    derived = await ecdsa_sd_2023.add_derived_proof(vc, ["/credentialSubject/name"])
    response = await client.post(
        "/verifiers/default/credentials/verify", json={"verifiableCredential": derived}
    )
    assert response.status == 200, await response.text()
    # mandatoryPointers that match nothing, or are not strings
    response = await issue(client, "ecdsa-sd", {"mandatoryPointers": ["/nothing"]})
    assert response.status == 400
    assert "PROOF_GENERATION_ERROR" in (await response.json())["detail"]
    response = await issue(client, "ecdsa-sd", {"mandatoryPointers": [1]})
    assert response.status == 400
    # still refused by instances without selective disclosure
    response = await issue(client, "ecdsa-rdfc-p256", {"mandatoryPointers": ["/issuer"]})
    assert response.status == 400
