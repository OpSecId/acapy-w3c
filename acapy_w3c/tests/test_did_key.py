import pytest

from acapy_w3c.specs.did_resolution.v1_0 import models
from acapy_w3c.specs.did_resolution.v1_0.methods import MethodError, key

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


@pytest.mark.parametrize("did", [ED25519, SECP256K1, P256, P384, P521])
def test_signature_key_document(did):
    document = key.create_document(did)
    multibase_value = did.split(":")[-1]
    vm_id = f"{did}#{multibase_value}"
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


def test_ecdsa_key_has_no_key_agreement():
    assert "keyAgreement" not in key.create_document(P521)


def test_version_component():
    did = "did:key:1:" + P256.split(":")[-1]
    assert key.create_document(did)["id"] == did


@pytest.mark.parametrize(
    "did",
    [
        "did:key:0:" + P256.split(":")[-1],  # version not positive
        "did:key:" + "u" + P256.split(":")[-1][1:],  # not base58-btc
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
    with pytest.raises(MethodError) as raised:
        key.create_document(BLS12_381_G2)
    assert raised.value.name == models.FEATURE_NOT_SUPPORTED


def test_varint_round_trip():
    for value in (0xE7, 0xED, 0x1200, 0x1202):
        assert key.decode_varint(key.encode_varint(value)) == (
            value,
            len(key.encode_varint(value)),
        )
