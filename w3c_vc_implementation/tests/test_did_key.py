import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed448, mldsa

from w3c_vc_implementation.specs.did_resolution.v1_0 import models
from w3c_vc_implementation.specs.did_resolution.v1_0.methods import MethodError, key

# Test vectors from the did:key spec, plus the DID Resolution test suite's
# P-521 test DID
ED25519 = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
ED25519_X25519 = "z6LSj72tK8brWgZja8NLRwPigth2T9QRiG1uH9oKZuKjdh9p"
SECP256K1 = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"
P256 = "did:key:zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv"
P384 = "did:key:z82LkvCwHNreneWpsgPEbV3gu1C6NFJEBg4srfJ5gdxEsMGRJUz2sG9FE42shbn2xkZJh54"
P521 = (
    "did:key:z2J9gcGbsEDUmANXS8iJTVefK5t4eCx9x5k8jr8EyXWekTiEet6Jt6gwup2aWawzhHyMad"
    "vVMFcQ3ruwqg1Y8rYzjto1ccQu"
)
P256_RAW = key.decode_public_key(P256.split(":")[-1])[1]
BLS12_381_G2 = (
    "did:key:zUC7EK3ZakmukHhuncwkbySmomv3FmrkmS36E4Ks5rsb6VQSRpoCrx6Hb8e2Nk6UvJFSdyw9"
    "NK1scFXJp21gNNYFjVWNgaqyGnkyhtagagCpQb5B7tagJu3HDbjQ8h5ypoHjwBb"
)

SEED = bytes(range(32))


def did_for(multicodec_value, raw):
    return "did:key:" + key.encode_multibase(multicodec_value, raw)


ED448_RAW = ed448.Ed448PrivateKey.from_private_bytes(bytes(57)).public_key()
ED448_RAW = ED448_RAW.public_bytes_raw()
ED448 = did_for(key.ED448_PUB, ED448_RAW)
MLDSA = {
    value: did_for(value, private.from_seed_bytes(SEED).public_key().public_bytes_raw())
    for value, private in (
        (key.MLDSA44_PUB, mldsa.MLDSA44PrivateKey),
        (key.MLDSA65_PUB, mldsa.MLDSA65PrivateKey),
        (key.MLDSA87_PUB, mldsa.MLDSA87PrivateKey),
    )
}
# w3c-ccg/did-key-spec PR #78 test vectors (base64url DIDs, fragment "vm")
PR78 = json.loads((Path(__file__).parent / "did_key_pr78_vectors.json").read_text())
PR78_SLHDSA = PR78["slhdsa-sha2-128s"]
PR78_MLDSA44 = PR78["mldsa-44"]
PQ_DIDS = list(MLDSA.values()) + [PR78[name] for name in PR78 if name != "source"]
SIGNATURE_DIDS = [ED25519, SECP256K1, P256, P384, P521, ED448, BLS12_381_G2]
SIGNATURE_DIDS += PQ_DIDS


@pytest.mark.parametrize("did", SIGNATURE_DIDS)
def test_signature_key_document(did):
    document = key.create_document(did)
    multibase_value = did.split(":")[-1]
    fragment = "vm" if did in PQ_DIDS else multibase_value
    vm_id = f"{did}#{fragment}"
    assert document["@context"] == ["https://www.w3.org/ns/did/v1.1"]
    assert document["id"] == did
    assert document["verificationMethod"][0] == {
        "id": vm_id,
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": multibase_value,
    }
    for relationship in (
        "authentication",
        "assertionMethod",
        "capabilityInvocation",
        "capabilityDelegation",
    ):
        assert document[relationship] == [vm_id]


def test_ed25519_derives_x25519_key_agreement():
    document = key.create_document(ED25519)
    x25519_id = f"{ED25519}#{ED25519_X25519}"
    assert document["keyAgreement"] == [x25519_id]
    assert document["verificationMethod"][1]["publicKeyMultibase"] == ED25519_X25519


def test_x25519_key_is_key_agreement_only():
    did = f"did:key:{ED25519_X25519}"
    document = key.create_document(did)
    assert document["keyAgreement"] == [f"{did}#{ED25519_X25519}"]
    assert "authentication" not in document


@pytest.mark.parametrize("did", [P521, ED448, BLS12_381_G2, MLDSA[key.MLDSA44_PUB]])
def test_other_signature_keys_have_no_key_agreement(did):
    assert "keyAgreement" not in key.create_document(did)


@pytest.mark.parametrize(
    "multicodec_value, length",
    [
        (key.ED448_PUB, 57),
        (key.MLDSA44_PUB, 1312),
        (key.MLDSA65_PUB, 1952),
        (key.MLDSA87_PUB, 2592),
        (key.BLS12_381_G2_PUB, 96),
    ],
)
def test_new_key_type_lengths(multicodec_value, length):
    assert key.KEY_TYPES[multicodec_value].length == length
    with pytest.raises(MethodError) as raised:
        key.create_document(did_for(multicodec_value, bytes(length - 1)))
    assert raised.value.name == models.INVALID_DID
    assert "invalidPublicKeyLength" in raised.value.detail


def test_pr78_slhdsa_vector_document():
    # the full DID document of PR #78's SLH-DSA-SHA2-128s example
    vm_id = f"{PR78_SLHDSA}#vm"
    assert key.create_document(PR78_SLHDSA) == {
        "@context": ["https://www.w3.org/ns/did/v1.1"],
        "id": PR78_SLHDSA,
        "verificationMethod": [
            {
                "id": vm_id,
                "type": "Multikey",
                "controller": PR78_SLHDSA,
                "publicKeyMultibase": PR78_SLHDSA.split(":")[-1],
            }
        ],
        "authentication": [vm_id],
        "assertionMethod": [vm_id],
        "capabilityInvocation": [vm_id],
        "capabilityDelegation": [vm_id],
    }


def test_pr78_mldsa_vector_prefixes():
    # PR #78: ML-DSA-44 DIDs start with did:key:ukC, SLH-DSA with did:key:uoC
    assert PR78_MLDSA44.startswith("did:key:ukC")
    assert key.create_document(PR78_MLDSA44)["verificationMethod"][0]["id"].endswith(
        "#vm"
    )
    assert MLDSA[key.MLDSA65_PUB].startswith("did:key:ukS")
    assert MLDSA[key.MLDSA87_PUB].startswith("did:key:uki")


def z_form(multicodec_value, raw):
    return (
        "did:key:z"
        + key.base58.b58encode(key.encode_varint(multicodec_value) + raw).decode()
    )


def u_form(multicodec_value, raw):
    data = key.encode_varint(multicodec_value) + raw
    return "did:key:u" + key.base64.urlsafe_b64encode(data).rstrip(b"=").decode()


MLDSA44_RAW = key.decode_public_key(PR78_MLDSA44.split(":")[-1])[1]


@pytest.mark.parametrize(
    "did",
    [
        z_form(key.MLDSA44_PUB, MLDSA44_RAW),  # post-quantum key in z form
        u_form(key.ED25519_PUB, P256_RAW[1:]),  # classic key in u form
        PR78_SLHDSA + "=",  # padding
        PR78_SLHDSA[:-1] + "+",  # not base64url
        PR78_SLHDSA[:-1] + "R",  # non-canonical trailing bits
    ],
)
def test_pr78_invalid_forms(did):
    with pytest.raises(MethodError) as raised:
        key.create_document(did)
    assert raised.value.name == models.INVALID_DID


def test_ed448_accepts_real_keys():
    for _ in range(20):
        raw = ed448.Ed448PrivateKey.generate().public_key().public_bytes_raw()
        assert key.create_document(did_for(key.ED448_PUB, raw))


def off_curve_ed448():
    # the smallest y with no x on the curve (RFC 8032 5.2.3 step 3 fails)
    y = 2
    while True:
        try:
            key.ed448_y(y.to_bytes(57, "little"))
        except MethodError:
            return y.to_bytes(57, "little")
        y += 1


BLS_RAW = key.decode_public_key(BLS12_381_G2.split(":")[-1])[1]


@pytest.mark.parametrize(
    "multicodec_value, raw",
    [
        (key.ED448_PUB, off_curve_ed448()),
        (key.ED448_PUB, b"\xff" * 57),  # y >= p
        (key.BLS12_381_G2_PUB, BLS_RAW[:5] + bytes([BLS_RAW[5] ^ 0xFF]) + BLS_RAW[6:]),
    ],
)
def test_new_key_type_invalid_points(multicodec_value, raw):
    with pytest.raises(MethodError) as raised:
        key.create_document(did_for(multicodec_value, raw))
    assert raised.value.name == models.INVALID_DID
    assert "invalidPublicKey" in raised.value.detail


def test_version_component():
    did = "did:key:1:" + P256.split(":")[-1]
    assert key.create_document(did)["id"] == did


@pytest.mark.parametrize(
    "did",
    [
        "did:key:0:" + P256.split(":")[-1],  # version not positive
        "did:key:" + "m" + P256.split(":")[-1][1:],  # multibase header not z or u
        "did:key:z0OIl",  # not base58
        "did:key:" + key.encode_multibase(key.P256_PUB, P256_RAW[:-1]),  # length
        "did:key:" + key.encode_multibase(key.P256_PUB, b"\x05" + P256_RAW[1:]),
        "did:key:" + key.encode_multibase(key.ED25519_PUB, b"\xff" * 32),  # y >= p
    ],
)
def test_invalid_did_key(did):
    with pytest.raises(MethodError) as raised:
        key.create_document(did)
    assert raised.value.name == models.INVALID_DID


def test_unsupported_key_type():
    # bls12_381-g1-pub (0xea) is not supported
    with pytest.raises(MethodError) as raised:
        key.create_document(did_for(0xEA, bytes(48)))
    assert raised.value.name == models.FEATURE_NOT_SUPPORTED


def test_varint_round_trip():
    for value in (0xE7, 0xED, 0x1200, 0x1202):
        assert key.decode_varint(key.encode_varint(value)) == (
            value,
            len(key.encode_varint(value)),
        )
