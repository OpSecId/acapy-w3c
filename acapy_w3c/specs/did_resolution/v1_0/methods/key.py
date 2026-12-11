"""Driver for the did:key method.

Method spec: The did:key Method v0.9, https://w3c.github.io/did-key-spec/

Reading a did:key DID deterministically expands it to a DID document
(section "Read"), using the algorithms of section "Create". The options of
the Document Creation Algorithm are fixed here: ``publicKeyFormat`` is
``Multikey``, ``enableExperimentalPublicKeyTypes`` is false and
``enableEncryptionKeyDerivation`` is true.

Supported public key types, by multicodec value: secp256k1 (``0xe7``),
X25519 (``0xec``), Ed25519 (``0xed``), P-256 (``0x1200``), P-384
(``0x1201``) and P-521 (``0x1202``). P-521 is not in the method spec's key
length table; its length (67 bytes, compressed) comes from the multicodec
table.
"""

import re
from dataclasses import dataclass

import base58
from cryptography.hazmat.primitives.asymmetric import ec

from .. import models
from ..models import DidDocumentMetadata, ResolutionOptions, ResolutionResult
from . import MethodError

METHOD = "key"

# did:key has a single version of each DID document, so versionTime selects
# that document for any time. versionId has no meaning for did:key.
SUPPORTED_OPTIONS = {"accept", "versionTime"}

# The did rule of the DID Syntax, applied to the identifier and to the
# verification method controller ("invalidDid" checks)
DID_PATTERN = re.compile(
    r"^did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*"
    r"(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+$"
)

DEFAULT_CONTEXT = ["https://www.w3.org/ns/did/v1.1"]

# Context Creation Algorithm table: type value -> context URL
CONTEXT_FOR_TYPE = {
    "Ed25519VerificationKey2020": "https://www.w3.org/ns/did/v1.1",
    "X25519KeyAgreementKey2020": "https://www.w3.org/ns/did/v1.1",
    "JsonWebKey": "https://www.w3.org/ns/did/v1.1",
    "Multikey": "https://www.w3.org/ns/did/v1.1",
}

VERIFICATION_RELATIONSHIPS = (
    "authentication",
    "assertionMethod",
    "capabilityInvocation",
    "capabilityDelegation",
    "keyAgreement",
)

SECP256K1_PUB = 0xE7
X25519_PUB = 0xEC
ED25519_PUB = 0xED
P256_PUB = 0x1200
P384_PUB = 0x1201
P521_PUB = 0x1202


@dataclass(frozen=True)
class KeyType:
    """A public key type: its multicodec name and raw public key length."""

    name: str
    length: int
    curve: ec.EllipticCurve | None = None


KEY_TYPES = {
    SECP256K1_PUB: KeyType("secp256k1-pub", 33, ec.SECP256K1()),
    X25519_PUB: KeyType("x25519-pub", 32),
    ED25519_PUB: KeyType("ed25519-pub", 32),
    P256_PUB: KeyType("p256-pub", 33, ec.SECP256R1()),
    P384_PUB: KeyType("p384-pub", 49, ec.SECP384R1()),
    P521_PUB: KeyType("p521-pub", 67, ec.SECP521R1()),
}


async def resolve(
    did: str, resolution_options: ResolutionOptions, *, profile=None
) -> ResolutionResult:
    """Read a did:key DID: expand it to its DID document.

    did:key DIDs are not stored in a registry, so they are never not found
    and never deactivated, and their documents carry no metadata.
    """
    return ResolutionResult(
        did_document=create_document(did),
        did_document_metadata=DidDocumentMetadata(),
    )


def create_document(identifier: str) -> dict:
    """Expand a did:key identifier to a DID document.

    Spec: Document Creation Algorithm
    https://w3c.github.io/did-key-spec/#document-creation-algorithm
    """
    document = {}
    components = identifier.split(":")
    if len(components) == 3:
        scheme, method, multibase_value = components
        version = "1"
    elif len(components) == 4:
        scheme, method, version, multibase_value = components
    else:
        raise invalid_did(f"{identifier} does not have the did:key syntax")
    if scheme != "did" or method != METHOD:
        raise invalid_did(f"{identifier} is not a did:key DID")
    if not version.isdigit() or int(version) < 1:
        raise invalid_did(f"version {version!r} is not a positive integer")
    if not multibase_value.startswith("z"):
        raise invalid_did("the multibase value does not use base58-btc ('z')")

    multicodec_value, raw_public_key_bytes = decode_public_key(multibase_value)
    check_public_key(multicodec_value, raw_public_key_bytes)

    document["id"] = identifier
    if not DID_PATTERN.match(identifier):
        raise invalid_did(f"{identifier} is not a valid DID")

    if multicodec_value == X25519_PUB:
        # An X25519 key is a key agreement key: it cannot verify signatures,
        # so it goes in keyAgreement only, as in the Encryption Method
        # Creation Algorithm.
        encryption_method = verification_method(identifier, multibase_value)
        document["verificationMethod"] = [encryption_method]
        document["keyAgreement"] = [encryption_method["id"]]
    else:
        signature_method = verification_method(identifier, multibase_value)
        document["verificationMethod"] = [signature_method]
        for relationship in (
            "authentication",
            "assertionMethod",
            "capabilityInvocation",
            "capabilityDelegation",
        ):
            document[relationship] = [signature_method["id"]]

        # enableEncryptionKeyDerivation: only Ed25519 keys have a derived
        # X25519 key (Derive Encryption Key Algorithm)
        if multicodec_value == ED25519_PUB:
            encryption_multibase = encode_multibase(
                X25519_PUB, ed25519_to_x25519(raw_public_key_bytes)
            )
            encryption_method = verification_method(identifier, encryption_multibase)
            document["verificationMethod"].append(encryption_method)
            document["keyAgreement"] = [encryption_method["id"]]

    return {"@context": create_context(document), **document}


def verification_method(identifier: str, multibase_value: str) -> dict:
    """Build a Multikey verification method.

    Spec: Signature Method Creation Algorithm and Encryption Method Creation
    Algorithm
    https://w3c.github.io/did-key-spec/#signature-method-creation-algorithm

    The id ends with the multibase value, as in the spec's example (the
    algorithm's text says the multicodec value).
    """
    method = {
        "id": f"{identifier}#{multibase_value}",
        "type": "Multikey",
        "controller": identifier,
        "publicKeyMultibase": multibase_value,
    }
    if not DID_PATTERN.match(method["controller"]):
        raise invalid_did(f"{identifier} is not a valid DID")
    return method


def decode_public_key(multibase_value: str) -> tuple[int, bytes]:
    """Decode a base58-btc multibase value to a multicodec value and raw key.

    Spec: Decode Public Key Algorithm
    https://w3c.github.io/did-key-spec/#decode-public-key-algorithm
    """
    try:
        decoded = base58.b58decode(multibase_value[1:])
    except ValueError as error:
        raise invalid_did(f"the multibase value is not base58-btc: {error}") from error
    multicodec_value, header_length = decode_varint(decoded)
    return multicodec_value, decoded[header_length:]


def check_public_key(multicodec_value: int, raw_public_key_bytes: bytes) -> KeyType:
    """Check the raw public key's length and encoding for its key type.

    Spec: Signature Method Creation Algorithm, steps on the key length
    ("invalidPublicKeyLength") and encoding ("invalidPublicKey")
    https://w3c.github.io/did-key-spec/#signature-method-creation-algorithm
    """
    key_type = KEY_TYPES.get(multicodec_value)
    if key_type is None:
        raise MethodError(
            models.FEATURE_NOT_SUPPORTED,
            f"public key type with multicodec value {multicodec_value:#x} "
            "is not supported",
        )
    if len(raw_public_key_bytes) != key_type.length:
        raise invalid_did(
            f"invalidPublicKeyLength: {key_type.name} public key is "
            f"{len(raw_public_key_bytes)} bytes, expected {key_type.length}"
        )
    if key_type.curve is not None:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(
                key_type.curve, raw_public_key_bytes
            )
        except ValueError as error:
            raise invalid_did(
                f"invalidPublicKey: not a {key_type.name} public key"
            ) from error
    elif multicodec_value == ED25519_PUB:
        ed25519_y(raw_public_key_bytes)
    return key_type


def create_context(document: dict) -> list[str]:
    """Build the @context array of the DID document.

    Spec: Context Creation Algorithm
    https://w3c.github.io/did-key-spec/#context-creation-algorithm

    The default context is DID v1.1, as in the spec's example; the algorithm's
    advice of DID v1 as the first element would add a second core context.
    """
    context_array = list(DEFAULT_CONTEXT)
    methods = {m["id"]: m for m in document.get("verificationMethod", [])}
    for relationship in VERIFICATION_RELATIONSHIPS:
        for entry in document.get(relationship, []):
            method = methods.get(entry) if isinstance(entry, str) else entry
            url = CONTEXT_FOR_TYPE.get((method or {}).get("type"))
            if url and url not in context_array:
                context_array.append(url)
    return context_array


def decode_varint(data: bytes) -> tuple[int, int]:
    """Decode an unsigned varint (multicodec header): value and byte count."""
    value = 0
    for index, byte in enumerate(data[:9]):
        value |= (byte & 0x7F) << (7 * index)
        if not byte & 0x80:
            return value, index + 1
    raise invalid_did("the multicodec header is not a valid varint")


def encode_varint(value: int) -> bytes:
    """Encode an unsigned varint."""
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode_multibase(multicodec_value: int, raw_public_key_bytes: bytes) -> str:
    """Encode a public key as a base58-btc multibase multicodec value."""
    return (
        "z"
        + base58.b58encode(
            encode_varint(multicodec_value) + raw_public_key_bytes
        ).decode()
    )


# Curve25519 field prime and the Ed25519 curve constant d
P25519 = 2**255 - 19
ED25519_D = (-121665 * pow(121666, -1, P25519)) % P25519


def ed25519_y(raw_public_key_bytes: bytes) -> int:
    """Decode an Ed25519 public key (RFC 8032 5.1.3) and return its y.

    Raises "invalidPublicKey" when the bytes are not a point on the curve.
    """
    y = int.from_bytes(raw_public_key_bytes, "little") & ((1 << 255) - 1)
    x_sign = raw_public_key_bytes[31] >> 7
    if y >= P25519:
        raise invalid_did("invalidPublicKey: not an ed25519-pub public key")
    u = (y * y - 1) % P25519
    v = (ED25519_D * y * y + 1) % P25519
    x = u * pow(v, 3, P25519) * pow(u * pow(v, 7, P25519), (P25519 - 5) // 8, P25519)
    x %= P25519
    if (v * x * x - u) % P25519 != 0:
        x = x * pow(2, (P25519 - 1) // 4, P25519) % P25519
        if (v * x * x - u) % P25519 != 0:
            raise invalid_did("invalidPublicKey: not an ed25519-pub public key")
    if x == 0 and x_sign == 1:
        raise invalid_did("invalidPublicKey: not an ed25519-pub public key")
    return y


def ed25519_to_x25519(raw_public_key_bytes: bytes) -> bytes:
    """Derive the X25519 public key of an Ed25519 public key.

    Spec: Derive Encryption Key Algorithm, which uses the Ed25519 to
    Curve25519 mapping u = (1 + y) / (1 - y) referenced from [[OSCORE]]
    https://w3c.github.io/did-key-spec/#derive-encryption-key-algorithm
    """
    y = ed25519_y(raw_public_key_bytes)
    if y == 1:
        raise invalid_did("invalidPublicKey: ed25519-pub key is the identity point")
    u = (1 + y) * pow(1 - y, -1, P25519) % P25519
    return u.to_bytes(32, "little")


def invalid_did(detail: str) -> MethodError:
    """An "invalidDid" class error of the method spec, as INVALID_DID."""
    return MethodError(models.INVALID_DID, detail)
