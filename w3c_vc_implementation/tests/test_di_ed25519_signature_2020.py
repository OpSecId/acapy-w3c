import copy
import hashlib
import json
from pathlib import Path

import base58
import pytest
from aries_askar import Key, KeyAlg

from w3c_vc_implementation.common import jsonld
from w3c_vc_implementation.common.problems import ProblemError
from w3c_vc_implementation.specs.vc_data_integrity.v1_0 import algorithms
from w3c_vc_implementation.specs.vc_di_eddsa.v1_0.algorithms import Ed25519Signer
from w3c_vc_implementation.specs.vc_di_eddsa.v1_0.cryptosuites import (
    ed25519_signature_2020,
    eddsa_jcs_2022,
    eddsa_rdfc_2022,
)
from w3c_vc_implementation.specs.vc_di_eddsa.v1_0.cryptosuites.ed25519_signature_2020 import (
    Ed25519Signature2020,
    ed25519_verification_key_2020,
)

VECTORS = Path(__file__).parent / "vectors"
SUITE = Ed25519Signature2020()
CREATED = "2023-02-24T23:36:38Z"
PUBLIC = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
VM = f"did:key:{PUBLIC}#{PUBLIC}"


def load(name):
    return json.loads((VECTORS / "ed25519-signature-2020" / name).read_text())


@pytest.fixture
def signer():
    pair = json.loads((VECTORS / "vc-di-eddsa" / "keyPair.json").read_text())
    secret = base58.b58decode(pair["privateKeyMultibase"][1:])[2:]
    key = Key.from_secret_bytes(KeyAlg.ED25519, secret)
    return Ed25519Signer(key, VM)


def options(**extra):
    values = {
        "created": CREATED,
        "verificationMethod": VM,
        "proofPurpose": "assertionMethod",
        **extra,
    }
    return algorithms.proof_options(SUITE, **values)


async def secure(document, signer, **extra):
    document = algorithms.inject_context(document, SUITE)
    return await algorithms.add_proof(document, SUITE, options(**extra), signer)


# Registry


def test_registered_by_proof_type():
    assert (
        algorithms.instantiate_cryptosuite({"type": "Ed25519Signature2020"}) is not None
    )
    assert isinstance(
        algorithms.instantiate_cryptosuite({"type": "Ed25519Signature2020"}),
        Ed25519Signature2020,
    )


def test_not_a_data_integrity_cryptosuite():
    """Its proofs are not DataIntegrityProof; it has no cryptosuite name."""
    assert (
        algorithms.instantiate_cryptosuite(
            {"type": "DataIntegrityProof", "cryptosuite": "Ed25519Signature2020"}
        )
        is None
    )
    assert algorithms.instantiate_cryptosuite({"type": "Unknown2020"}) is None


def test_proof_options():
    assert options() == {
        "type": "Ed25519Signature2020",
        "created": CREATED,
        "verificationMethod": VM,
        "proofPurpose": "assertionMethod",
    }
    rdfc = algorithms.CRYPTOSUITES["eddsa-rdfc-2022"]
    assert algorithms.proof_options(rdfc) == {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-rdfc-2022",
    }


# Context injection (VC Data Integrity 2.4.2)


@pytest.mark.parametrize("name", ["unsigned-vc20.json", "unsigned-vc11.json"])
def test_context_injected(name):
    document = load(name)
    injected = algorithms.inject_context(document, SUITE)
    assert injected["@context"] == [*document["@context"], jsonld.ED25519_2020_V1]
    assert algorithms.inject_context(injected, SUITE) == injected


def test_context_not_injected_when_type_mapped():
    document = load("unsigned-vc20.json")
    document["@context"] = [
        *document["@context"],
        {"Ed25519Signature2020": "https://w3id.org/security#Ed25519Signature2020"},
    ]
    assert algorithms.inject_context(document, SUITE) == document


def test_data_integrity_suites_inject_data_integrity_context():
    """2.4.2: DataIntegrityProof gets data-integrity/v2 unless already mapped."""
    rdfc = algorithms.CRYPTOSUITES["eddsa-rdfc-2022"]
    document = load("unsigned-vc11.json")
    injected = algorithms.inject_context(document, rdfc)
    assert injected["@context"] == [*document["@context"], jsonld.DATA_INTEGRITY_V2]
    # The VC Data Model v2.0 context maps DataIntegrityProof already
    document = load("unsigned-vc20.json")
    assert algorithms.inject_context(document, rdfc) == document


# Known answers: the reference implementation's signatures


@pytest.mark.parametrize("version", ["vc20", "vc11"])
async def test_matches_reference_signature(signer, version):
    """Ed25519 is deterministic, so the proof matches the reference byte for byte."""
    secured = await secure(load(f"unsigned-{version}.json"), signer)
    assert secured == load(f"signed-{version}.json")


@pytest.mark.parametrize("version", ["vc20", "vc11"])
async def test_reference_signature_verifies(version):
    result = await algorithms.verify_proof(
        "application/vc", load(f"signed-{version}.json")
    )
    assert result.verified, result.errors
    assert result.verified_document == {
        k: v for k, v in load(f"signed-{version}.json").items() if k != "proof"
    }


def test_proof_representation(signer):
    """A.1.2.1: proofValue is a base-58-btc Multibase detached Ed25519 signature."""
    proof = load("signed-vc20.json")["proof"]
    assert proof["proofValue"].startswith("z")
    assert len(base58.b58decode(proof["proofValue"][1:])) == 64
    assert "cryptosuite" not in proof


# Changed and malformed proofs


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["credentialSubject"].update(alumniOf="Another School"),
        lambda d: d["proof"].update(created="2023-02-24T23:36:39Z"),
        lambda d: d["proof"].update(proofValue="z" + "1" * 80),
        lambda d: d["proof"].pop("verificationMethod"),
        lambda d: d["proof"].pop("created"),
        lambda d: d["proof"].update(created="not a date"),
        lambda d: d["proof"].update(proofPurpose="authentication-not-listed"),
        lambda d: d["proof"].update(type="DataIntegrityProof"),
        lambda d: d["proof"].update(type="Ed25519Signature2018"),
        lambda d: d.update({"@context": d["@context"][:-1]}),
    ],
)
async def test_changed_documents_do_not_verify(change):
    document = load("signed-vc20.json")
    change(document)
    result = await algorithms.verify_proof("application/vc", document)
    assert not result.verified
    assert result.errors


async def test_proof_value_too_long():
    """A signature is exactly 64 bytes (the suite appends 32 random bytes)."""
    document = load("signed-vc20.json")
    signature = base58.b58decode(document["proof"]["proofValue"][1:])
    document["proof"]["proofValue"] = (
        "z" + base58.b58encode(signature + bytes(32)).decode()
    )
    result = await algorithms.verify_proof("application/vc", document)
    assert not result.verified
    assert "64" in result.errors[0]["detail"]


async def test_proof_value_not_base58btc():
    document = load("signed-vc20.json")
    document["proof"]["proofValue"] = "u" + document["proof"]["proofValue"][1:]
    assert not (await algorithms.verify_proof("application/vc", document)).verified


async def sign_with(signer, document, hash_data):
    proof = options()
    proof["proofValue"] = "z" + base58.b58encode(signer.sign(hash_data)).decode()
    return {**document, "proof": proof}


async def test_jcs_canonicalization_refused(signer):
    """The transformation is RDF canonicalization: a JCS-based proof does not verify."""
    document = algorithms.inject_context(load("unsigned-vc20.json"), SUITE)
    config = {**options(), "@context": document["@context"]}
    hash_data = ed25519_signature_2020.hashing(
        eddsa_jcs_2022.jcs(document), eddsa_jcs_2022.jcs(config)
    )
    signed = await sign_with(signer, document, hash_data)
    assert not (await algorithms.verify_proof("application/vc", signed)).verified


async def test_sha512_hashing_refused(signer):
    """The hashing algorithm is SHA-256: a SHA-512 based proof does not verify."""
    document = algorithms.inject_context(load("unsigned-vc20.json"), SUITE)
    canonical_document = jsonld.canonize(document)
    canonical_config = jsonld.canonize({**options(), "@context": document["@context"]})
    hash_data = (
        hashlib.sha512(canonical_config.encode()).digest()
        + hashlib.sha512(canonical_document.encode()).digest()
    )
    signed = await sign_with(signer, document, hash_data)
    assert not (await algorithms.verify_proof("application/vc", signed)).verified


async def test_eddsa_suites_refuse_ed25519_signature_2020():
    """The eddsa-2022 cryptosuites do not accept the earlier proof type."""
    document = load("signed-vc20.json")
    proof = document.pop("proof")
    for module in (eddsa_rdfc_2022, eddsa_jcs_2022):
        result = await module.verify_proof(document, proof)
        assert not result.verified


# Algorithms


def test_transformation_type():
    with pytest.raises(ProblemError) as error:
        ed25519_signature_2020.transformation(
            load("unsigned-vc20.json"),
            {"type": "DataIntegrityProof", "cryptosuite": "eddsa-rdfc-2022"},
        )
    assert error.value.name == "PROOF_TRANSFORMATION_ERROR"


def test_proof_configuration_errors():
    document = algorithms.inject_context(load("unsigned-vc20.json"), SUITE)
    with pytest.raises(ProblemError) as error:
        ed25519_signature_2020.proof_configuration(
            document, {"type": "DataIntegrityProof"}
        )
    assert error.value.name == "PROOF_GENERATION_ERROR"
    with pytest.raises(ProblemError) as error:
        ed25519_signature_2020.proof_configuration(document, options(created="yesterday"))
    assert error.value.name == "PROOF_GENERATION_ERROR"


def test_hashing_is_two_sha256():
    hash_data = ed25519_signature_2020.hashing("document", "config")
    assert hash_data == (
        hashlib.sha256(b"config").digest() + hashlib.sha256(b"document").digest()
    )


async def test_create_proof_refuses_other_types(signer):
    with pytest.raises(ProblemError):
        await SUITE.create_proof(
            load("unsigned-vc20.json"),
            {"type": "DataIntegrityProof", "cryptosuite": "eddsa-rdfc-2022"},
            signer,
        )


async def test_proof_sets(signer):
    """An Ed25519Signature2020 proof can sit in a set with an eddsa-rdfc-2022 proof."""
    secured = await secure(load("unsigned-vc20.json"), signer)
    rdfc = algorithms.CRYPTOSUITES["eddsa-rdfc-2022"]
    both = await algorithms.add_proof_set_chain(
        secured,
        rdfc,
        algorithms.proof_options(
            rdfc, created=CREATED, verificationMethod=VM, proofPurpose="assertionMethod"
        ),
        signer,
    )
    assert [p["type"] for p in both["proof"]] == [
        "Ed25519Signature2020",
        "DataIntegrityProof",
    ]
    result = await algorithms.verify_proof("application/vc", both)
    assert result.verified, result.errors


# Verification methods (A.1.1.1)


def method(**changes):
    value = {
        "id": "https://example.com/issuer/123#key-0",
        "type": "Ed25519VerificationKey2020",
        "controller": "https://example.com/issuer/123",
        "publicKeyMultibase": "z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP",
    }
    value.update(changes)
    return {k: v for k, v in value.items() if v is not None}


def test_verification_method():
    raw = ed25519_verification_key_2020(method())
    assert len(raw) == 32


def test_did_key_multikey_is_its_2020_form():
    """did:key's publicKeyFormat option gives the same method as either type."""
    did = f"did:key:{PUBLIC}"
    raw = ed25519_verification_key_2020(
        method(id=VM, controller=did, type="Multikey", publicKeyMultibase=PUBLIC)
    )
    assert raw == base58.b58decode(PUBLIC[1:])[2:]


@pytest.mark.parametrize(
    "changes",
    [
        {"type": "Multikey"},
        {"type": "Ed25519VerificationKey2018"},
        {
            "type": "JsonWebKey",
            "publicKeyMultibase": None,
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": "A" * 43},
        },
        {"controller": "not a url"},
        {"controller": None},
        {"publicKeyMultibase": None},
        {"publicKeyMultibase": "u" + "A" * 46},
        # a 0xed01 header but only 31 key bytes
        {"publicKeyMultibase": "z" + base58.b58encode(b"\xed\x01" + bytes(31)).decode()},
        # an X25519 (0xec01) key
        {"publicKeyMultibase": "z" + base58.b58encode(b"\xec\x01" + bytes(32)).decode()},
    ],
)
def test_verification_method_refused(changes):
    with pytest.raises(ProblemError) as error:
        ed25519_verification_key_2020(method(**changes))
    assert error.value.name == "INVALID_VERIFICATION_METHOD"


async def test_round_trip_with_other_key():
    key = Key.generate(KeyAlg.ED25519)
    value = "z" + base58.b58encode(b"\xed\x01" + key.get_public_bytes()).decode()
    signer = Ed25519Signer(key, f"did:key:{value}#{value}")
    document = load("unsigned-vc11.json")
    document["issuer"] = f"did:key:{value}"
    secured = await algorithms.add_proof(
        algorithms.inject_context(document, SUITE),
        SUITE,
        algorithms.proof_options(
            SUITE,
            created=CREATED,
            verificationMethod=signer.verification_method,
            proofPurpose="assertionMethod",
        ),
        signer,
    )
    result = await algorithms.verify_proof(
        "application/vc", secured, expected_proof_purpose="assertionMethod"
    )
    assert result.verified, result.errors
    tampered = copy.deepcopy(secured)
    tampered["issuanceDate"] = "2021-01-01T00:00:00Z"
    assert not (await algorithms.verify_proof("application/vc", tampered)).verified
