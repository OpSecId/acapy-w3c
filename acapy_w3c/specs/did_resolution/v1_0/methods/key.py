"""Driver for the did:key method.

Method spec: The did:key Method v0.9, https://w3c.github.io/did-key-spec/

Reading a did:key DID deterministically expands it to a DID document
(section "Read"), using the algorithms of section "Create". The options of
the Document Creation Algorithm are fixed here: ``publicKeyFormat`` is
``Multikey``, ``enableExperimentalPublicKeyTypes`` is false and
``enableEncryptionKeyDerivation`` is true.

Supported public key types, by multicodec value: secp256k1 (``0xe7``),
X25519 (``0xec``), Ed25519 (``0xed``), P-256 (``0x1200``), P-384
(``0x1201``), P-521 (``0x1202``), Ed448 (``0x1203``), BLS12-381 G2 (``0xeb``,
the spec's BBS example), ML-DSA-44, -65 and -87 (``0x1210``-``0x1212``) and
SLH-DSA-SHA2-128s (``0x1220``).

Post-quantum key types follow w3c-ccg/did-key-spec PR #78 (open as of
2026-12-11): their multibase value uses base64url (``u``) and their
verification method id uses the fragment ``vm``, as in ``did:key:u...#vm``.
Each key type has one multibase header, so each key has one did:key DID; a
post-quantum key in ``z`` form, or another key in ``u`` form, is invalid.

The method spec's key length table lists only secp256k1, X25519, Ed25519,
P-256 and P-384. The other lengths come from the standard each multicodec
entry names: P-521 67 bytes (compressed SEC1), Ed448 57 bytes (RFC 8032),
ML-DSA 1312, 1952 and 2592 bytes (FIPS 204, Table 2), BLS12-381 G2 96 bytes
(compressed, as in the spec's example DID), SLH-DSA-SHA2-128s 32 bytes
(FIPS 205; also in PR #78's table).
"""

import base64
import re
from dataclasses import dataclass

import base58
from aries_askar import AskarError, Key, KeyAlg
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
ED448_PUB = 0x1203
MLDSA44_PUB = 0x1210
MLDSA65_PUB = 0x1211
MLDSA87_PUB = 0x1212
SLHDSA_SHA2_128S_PUB = 0x1220

BASE58_BTC = "z"
BASE64URL = "u"
BASE64URL_PATTERN = re.compile(r"[A-Za-z0-9_-]*")
BLS12_381_G2_PUB = 0xEB


@dataclass(frozen=True)
class KeyType:
    """A public key type: multicodec name, raw key length, DID form.

    ``header`` is the multibase header its DIDs use. ``fragment`` is the
    verification method fragment; None means the multibase value.
    """

    name: str
    length: int
    curve: ec.EllipticCurve | None = None
    header: str = BASE58_BTC
    fragment: str | None = None


KEY_TYPES = {
    SECP256K1_PUB: KeyType("secp256k1-pub", 33, ec.SECP256K1()),
    X25519_PUB: KeyType("x25519-pub", 32),
    ED25519_PUB: KeyType("ed25519-pub", 32),
    P256_PUB: KeyType("p256-pub", 33, ec.SECP256R1()),
    P384_PUB: KeyType("p384-pub", 49, ec.SECP384R1()),
    P521_PUB: KeyType("p521-pub", 67, ec.SECP521R1()),
    ED448_PUB: KeyType("ed448-pub", 57),
    BLS12_381_G2_PUB: KeyType("bls12_381-g2-pub", 96),
    # PR #78: base64url DIDs and the fixed fragment "vm"
    MLDSA44_PUB: KeyType("mldsa-44-pub", 1312, header=BASE64URL, fragment="vm"),
    MLDSA65_PUB: KeyType("mldsa-65-pub", 1952, header=BASE64URL, fragment="vm"),
    MLDSA87_PUB: KeyType("mldsa-87-pub", 2592, header=BASE64URL, fragment="vm"),
    SLHDSA_SHA2_128S_PUB: KeyType(
        "slhdsa-sha2-128s-pub", 32, header=BASE64URL, fragment="vm"
    ),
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
    if multibase_value[:1] not in (BASE58_BTC, BASE64URL):
        raise invalid_did(
            "the multibase value does not use base58-btc ('z') or base64url ('u')"
        )

    multicodec_value, raw_public_key_bytes = decode_public_key(multibase_value)
    key_type = check_public_key(
        multicodec_value, raw_public_key_bytes, multibase_value[0]
    )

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
        signature_method = verification_method(
            identifier, multibase_value, key_type.fragment
        )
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


def verification_method(
    identifier: str, multibase_value: str, fragment: str | None = None
) -> dict:
    """Build a Multikey verification method.

    Spec: Signature Method Creation Algorithm and Encryption Method Creation
    Algorithm
    https://w3c.github.io/did-key-spec/#signature-method-creation-algorithm

    The id ends with the multibase value, as in the spec's example (the
    algorithm's text says the multicodec value), or with the key type's fixed
    fragment (``vm`` for post-quantum keys, PR #78).
    """
    method = {
        "id": f"{identifier}#{fragment or multibase_value}",
        "type": "Multikey",
        "controller": identifier,
        "publicKeyMultibase": multibase_value,
    }
    if not DID_PATTERN.match(method["controller"]):
        raise invalid_did(f"{identifier} is not a valid DID")
    return method


def decode_public_key(multibase_value: str) -> tuple[int, bytes]:
    """Decode a multibase value to a multicodec value and raw key.

    ``z`` values are base58-btc; ``u`` values are base64url without padding
    (PR #78).

    Spec: Decode Public Key Algorithm
    https://w3c.github.io/did-key-spec/#decode-public-key-algorithm
    """
    if multibase_value.startswith(BASE64URL):
        decoded = base64url_decode(multibase_value[1:])
    else:
        try:
            decoded = base58.b58decode(multibase_value[1:])
        except ValueError as error:
            raise invalid_did(
                f"the multibase value is not base58-btc: {error}"
            ) from error
    multicodec_value, header_length = decode_varint(decoded)
    return multicodec_value, decoded[header_length:]


def base64url_decode(value: str) -> bytes:
    """Decode unpadded base64url, accepting only its canonical encoding.

    Padding, other characters and non-zero trailing bits are invalid, so each
    key has exactly one ``u`` form.
    """
    if not BASE64URL_PATTERN.fullmatch(value) or len(value) % 4 == 1:
        raise invalid_did("the multibase value is not unpadded base64url")
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode() != value:
        raise invalid_did("the multibase value is not canonical base64url")
    return decoded


def check_public_key(
    multicodec_value: int, raw_public_key_bytes: bytes, multibase_header: str = "z"
) -> KeyType:
    """Check the raw public key's length, encoding and DID form for its type.

    Spec: Signature Method Creation Algorithm, steps on the key length
    ("invalidPublicKeyLength") and encoding ("invalidPublicKey"); PR #78 adds
    the multibase header check ("invalidDid")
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
    if multibase_header != key_type.header:
        raise invalid_did(
            f"{key_type.name} did:key values use the multibase header "
            f"'{key_type.header}', not '{multibase_header}'"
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
    elif multicodec_value == ED448_PUB:
        ed448_y(raw_public_key_bytes)
    elif multicodec_value == BLS12_381_G2_PUB:
        try:
            # Askar decompresses the point and rejects one not on the curve
            Key.from_public_bytes(KeyAlg.BLS12_381_G2, raw_public_key_bytes)
        except AskarError as error:
            raise invalid_did(
                f"invalidPublicKey: not a {key_type.name} public key"
            ) from error
    # ML-DSA and SLH-DSA: the length check is the whole check. FIPS 204
    # pkDecode reads rho and 10-bit t1 coefficients, and an FIPS 205 public
    # key is PK.seed || PK.root, so any bytes of the right length decode.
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
    """Encode a public key as a multibase multicodec value.

    The key type decides the multibase header: base64url for post-quantum
    keys (PR #78), base58-btc for the others.
    """
    key_type = KEY_TYPES.get(multicodec_value)
    data = encode_varint(multicodec_value) + raw_public_key_bytes
    if key_type is not None and key_type.header == BASE64URL:
        return BASE64URL + base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    return BASE58_BTC + base58.b58encode(data).decode()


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


# Ed448 field prime and curve constant d (RFC 8032 5.2)
P448 = 2**448 - 2**224 - 1
ED448_D = -39081 % P448


def ed448_y(raw_public_key_bytes: bytes) -> int:
    """Decode an Ed448 public key (RFC 8032 5.2.3) and return its y.

    Raises "invalidPublicKey" when the bytes are not a point on the curve.
    """
    value = int.from_bytes(raw_public_key_bytes, "little")
    x_sign = value >> 455
    y = value & ((1 << 455) - 1)
    if y >= P448:
        raise invalid_did("invalidPublicKey: not an ed448-pub public key")
    u = (y * y - 1) % P448
    v = (ED448_D * y * y - 1) % P448
    x = u**3 * v * pow(u**5 * v**3, (P448 - 3) // 4, P448) % P448
    if (v * x * x - u) % P448 != 0:
        raise invalid_did("invalidPublicKey: not an ed448-pub public key")
    if x == 0 and x_sign == 1:
        raise invalid_did("invalidPublicKey: not an ed448-pub public key")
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
