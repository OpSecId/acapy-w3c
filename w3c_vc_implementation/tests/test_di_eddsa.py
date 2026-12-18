import copy
import json
from pathlib import Path

import base58
import pytest
from aries_askar import Key, KeyAlg

from w3c_vc_implementation.specs.vc_data_integrity.v1_0 import algorithms
from w3c_vc_implementation.specs.vc_di_eddsa.v1_0.algorithms import Ed25519Signer, did_key
from w3c_vc_implementation.specs.vc_di_eddsa.v1_0.cryptosuites import (
    eddsa_jcs_2022,
    eddsa_rdfc_2022,
)

VECTORS = Path(__file__).parent / "vectors" / "vc-di-eddsa"


def load(name):
    return json.loads((VECTORS / name).read_text())


@pytest.fixture
def spec_signer():
    pair = load("keyPair.json")
    secret = base58.b58decode(pair["privateKeyMultibase"][1:])[2:]
    key = Key.from_secret_bytes(KeyAlg.ED25519, secret)
    value = pair["publicKeyMultibase"]
    return Ed25519Signer(key, f"did:key:{value}#{value}")


def options(cryptosuite):
    return {
        "type": "DataIntegrityProof",
        "cryptosuite": cryptosuite,
        "created": "2023-02-24T23:36:38Z",
        "verificationMethod": (
            "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
            "#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        ),
        "proofPurpose": "assertionMethod",
    }


@pytest.mark.parametrize(
    "module, signed",
    [(eddsa_rdfc_2022, "signed-rdfc.json"), (eddsa_jcs_2022, "signed-jcs.json")],
)
async def test_spec_vectors(module, signed, spec_signer):
    proof = await module.create_proof(
        load("unsigned.json"), options(module.CRYPTOSUITE), spec_signer
    )
    assert proof["proofValue"] == load(signed)["proof"]["proofValue"]
    result = await algorithms.verify_proof(
        "application/vc", load(signed), expected_proof_purpose="assertionMethod"
    )
    assert result.verified, result.errors


def test_rdfc_canonical_document():
    expected = (VECTORS / "rdfc-canonDocDataInt.txt").read_text()
    assert (
        eddsa_rdfc_2022.transformation(load("unsigned.json"), options("eddsa-rdfc-2022"))
        == expected
    )


@pytest.mark.parametrize("signed", ["signed-rdfc.json", "signed-jcs.json"])
@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["credentialSubject"].update(changed=True),
        lambda d: d["proof"].update(proofValue="z" + "1" * 80),
        lambda d: d["proof"].pop("verificationMethod"),
        lambda d: d["proof"].update(type="Ed25519Signature2020"),
        lambda d: d["proof"].update(cryptosuite="unknown"),
        lambda d: d["proof"].update(created="not a date"),
        lambda d: d.update(proof="not a map"),
    ],
)
async def test_changed_documents_do_not_verify(signed, change):
    document = load(signed)
    change(document)
    result = await algorithms.verify_proof("application/vc", document)
    assert not result.verified
    assert result.errors


async def test_wrong_proof_purpose_or_challenge():
    document = load("signed-rdfc.json")
    result = await algorithms.verify_proof(
        "application/vc", document, expected_proof_purpose="authentication"
    )
    assert not result.verified
    result = await algorithms.verify_proof("application/vc", document, challenge="x")
    assert result.errors[0]["title"] == "INVALID_CHALLENGE_ERROR"
    result = await algorithms.verify_proof("application/vc", document, domain="d")
    assert result.errors[0]["title"] == "INVALID_DOMAIN_ERROR"


async def proof_options(signer, cryptosuite, **extra):
    return {
        **options(cryptosuite),
        "verificationMethod": signer.verification_method,
        **extra,
    }


@pytest.fixture
def issuer():
    key = Key.generate(KeyAlg.ED25519)
    did, method = did_key(key)
    return did, Ed25519Signer(key, method)


@pytest.mark.parametrize("cryptosuite", ["eddsa-rdfc-2022", "eddsa-jcs-2022"])
async def test_proof_sets_and_chains(issuer, cryptosuite):
    did, signer = issuer
    suite = algorithms.CRYPTOSUITES[cryptosuite]
    document = load("unsigned.json")
    document["issuer"] = did
    first = await algorithms.add_proof(
        document,
        suite,
        await proof_options(signer, cryptosuite, id="urn:uuid:first"),
        signer,
    )
    # proof set
    proof_set = await algorithms.add_proof_set_chain(
        first, suite, await proof_options(signer, cryptosuite), signer
    )
    assert (await algorithms.verify_proof("application/vc", proof_set)).verified
    # proof chain
    chain = await algorithms.add_proof_set_chain(
        first,
        suite,
        await proof_options(signer, cryptosuite, previousProof="urn:uuid:first"),
        signer,
    )
    assert (await algorithms.verify_proof("application/vc", chain)).verified
    broken = copy.deepcopy(chain)
    broken["proof"][0]["proofValue"] = "z" + "1" * 80
    assert not (await algorithms.verify_proof("application/vc", broken)).verified
    missing = copy.deepcopy(chain)
    missing["proof"][1]["previousProof"] = "urn:uuid:missing"
    assert not (await algorithms.verify_proof("application/vc", missing)).verified
    with pytest.raises(Exception):
        await algorithms.add_proof_set_chain(
            first,
            suite,
            await proof_options(signer, cryptosuite, previousProof="urn:uuid:none"),
            signer,
        )
