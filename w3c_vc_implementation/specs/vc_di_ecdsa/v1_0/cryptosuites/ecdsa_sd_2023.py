"""The ecdsa-sd-2023 cryptosuite and its functions.

Spec: Data Integrity ECDSA Cryptosuites v1.0, 3.5 ecdsa-sd-2023 Functions
and 3.6 ecdsa-sd-2023 Algorithms
https://www.w3.org/TR/vc-di-ecdsa/#ecdsa-sd-2023

The issuer signs with a P-256 key (base signature, SHA-256), and each
non-mandatory N-Quad with a proof-scoped P-256 key.
"""

import copy
import hashlib
import os
from dataclasses import dataclass

import cbor2
from aries_askar import Key, KeyAlg
from pyld.jsonld import JsonLdError

from .....common import jsonld, multikey
from .....common.problems import (
    DATA_LOSS_DETECTION_ERROR,
    PROOF_GENERATION_ERROR,
    PROOF_TRANSFORMATION_ERROR,
    PROOF_VERIFICATION_ERROR,
    ProblemError,
)
from .....common.verification_method import PublicKey
from ....vc_data_integrity.v1_0.algorithms import is_datetime
from ....vc_data_integrity.v1_0.models import (
    DATA_INTEGRITY_PROOF,
    CryptosuiteResult,
    Signer,
)
from .. import selective_disclosure as sd
from ..algorithms import retrieve_key, signer_key_type, verify_signature
from .ecdsa_rdfc_2019 import canonize

CRYPTOSUITE = "ecdsa-sd-2023"
KEY_TYPES = (multikey.P256,)

# 3.5.2 and 3.5.7: the CBOR tag 0xd95d00 (base proof) and 0xd95d01
# (derived proof) start the decoded proofValue
BASE_PROOF_HEADER = b"\xd9\x5d\x00"
DERIVED_PROOF_HEADER = b"\xd9\x5d\x01"

# 3.6.2: "the HMAC key MUST be the same length as the digest size"
HMAC_KEY_SIZE = 32
# A P-256 signature (r || s) and a P-256 Multikey (header + compressed point)
SIGNATURE_SIZE = 64
PUBLIC_KEY_SIZE = 35


class EcdsaSd2023:
    """The ecdsa-sd-2023 cryptosuite instance (3.1 Instantiate Cryptosuite).

    ``create_proof`` creates a base proof (options.mandatoryPointers, if
    any, name the mandatory claims); ``verify_proof`` verifies a derived
    proof; ``add_derived_proof`` derives one from a base proof.
    """

    name = CRYPTOSUITE
    key_types = KEY_TYPES
    selective_disclosure = True

    async def create_proof(
        self, unsecured_document: dict, options: dict, signer: Signer
    ) -> dict:
        """3.6.1 Create Base Proof."""
        return await create_base_proof(unsecured_document, options, signer)

    async def verify_proof(
        self, unsecured_document: dict, proof: dict, *, profile=None
    ) -> CryptosuiteResult:
        """3.6.7 Verify Derived Proof."""
        return await verify_derived_proof(unsecured_document, proof, profile=profile)

    async def add_derived_proof(
        self, document: dict, selective_pointers: list[str]
    ) -> dict:
        """3.6.6 Add Derived Proof."""
        return await add_derived_proof(document, selective_pointers)


def _error(error_type: str, detail: str) -> ProblemError:
    return ProblemError(error_type, detail)


def sha256(data: bytes) -> bytes:
    """SHA-256."""
    return hashlib.sha256(data).digest()


def _proof_bytes(proof_value, header: bytes, error_type: str) -> bytes:
    """The CBOR payload of a proofValue, after checking its two headers."""
    # "If the proofValue string does not start with u ... an error MUST be
    # raised"
    if not isinstance(proof_value, str) or not proof_value.startswith("u"):
        raise _error(error_type, "proofValue is not a base64url Multibase value")
    try:
        decoded = sd.b64url_decode(proof_value[1:])
    except ValueError as error:
        raise _error(error_type, f"proofValue is not base64url: {error}") from error
    # "If the decodedProofValue does not start with the ECDSA-SD ... header
    # bytes ..., an error MUST be raised"
    if not decoded.startswith(header):
        kind = "base" if header == BASE_PROOF_HEADER else "derived"
        raise _error(error_type, f"proofValue is not an ecdsa-sd-2023 {kind} proof")
    return decoded[len(header) :]


def _tag64(value):
    """Bytes for a byte string or a CBOR tag 64 (Uint8Array) of one."""
    if isinstance(value, cbor2.CBORTag) and value.tag == 64:
        value = value.value
    return value


def _cbor_array(payload: bytes, length: int, error_type: str) -> list:
    try:
        components = cbor2.loads(payload)
    except (cbor2.CBORDecodeError, ValueError) as error:
        raise _error(error_type, f"proofValue is not CBOR: {error}") from error
    if not isinstance(components, list) or len(components) != length:
        raise _error(error_type, f"proofValue is not a CBOR array of {length} items")
    return components


def _check_bytes(value, size: int | None, name: str, error_type: str) -> bytes:
    value = _tag64(value)
    if not isinstance(value, bytes) or (size is not None and len(value) != size):
        expected = f"{size} bytes" if size is not None else "bytes"
        raise _error(error_type, f"{name} is not {expected}")
    return value


# 3.5 ecdsa-sd-2023 Functions


def serialize_sign_data(
    proof_hash: bytes, public_key: bytes, mandatory_hash: bytes
) -> bytes:
    """Serialize the data to sign: proofHash, publicKey, mandatoryHash.

    Spec: 3.5.1 serializeSignData
    https://www.w3.org/TR/vc-di-ecdsa/#serializesigndata
    """
    return proof_hash + public_key + mandatory_hash


def serialize_base_proof_value(
    base_signature: bytes,
    public_key: bytes,
    hmac_key: bytes,
    signatures: list[bytes],
    mandatory_pointers: list[str],
) -> str:
    """Serialize a base proof value.

    Spec: 3.5.2 serializeBaseProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#serializebaseproofvalue
    """
    # 1: the header; 2: CBOR-encode the components; 3: base64url, header u
    components = [base_signature, public_key, hmac_key, signatures, mandatory_pointers]
    return "u" + sd.b64url(BASE_PROOF_HEADER + cbor2.dumps(components))


@dataclass
class BaseProofValue:
    """The components of a base proof value."""

    base_signature: bytes
    public_key: bytes
    hmac_key: bytes
    signatures: list[bytes]
    mandatory_pointers: list[str]


def parse_base_proof_value(
    proof_value: str, error_type: str = PROOF_VERIFICATION_ERROR
) -> BaseProofValue:
    """Parse a base proof value.

    Spec: 3.5.3 parseBaseProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#parsebaseproofvalue
    """
    # 1, 2: base64url, then the base proof header
    payload = _proof_bytes(proof_value, BASE_PROOF_HEADER, error_type)
    # 3: the CBOR components
    base_signature, public_key, hmac_key, signatures, pointers = _cbor_array(
        payload, 5, error_type
    )
    if not isinstance(signatures, list) or not isinstance(pointers, list):
        raise _error(error_type, "proofValue signatures or pointers are not arrays")
    if not all(isinstance(p, str) for p in pointers):
        raise _error(error_type, "proofValue mandatoryPointers are not strings")
    # 4
    return BaseProofValue(
        _check_bytes(base_signature, SIGNATURE_SIZE, "baseSignature", error_type),
        _check_bytes(public_key, PUBLIC_KEY_SIZE, "publicKey", error_type),
        _check_bytes(hmac_key, HMAC_KEY_SIZE, "hmacKey", error_type),
        [_check_bytes(s, SIGNATURE_SIZE, "a signature", error_type) for s in signatures],
        pointers,
    )


@dataclass
class DisclosureData:
    """The data a derived proof is made from (3.5.4 createDisclosureData)."""

    base_signature: bytes
    public_key: bytes
    signatures: list[bytes]
    label_map: dict[str, str]
    mandatory_indexes: list[int]
    reveal_document: dict


def create_disclosure_data(
    document: dict, proof: dict, selective_pointers: list[str]
) -> DisclosureData:
    """Create the data needed to derive a proof.

    ``document`` is the secured document without its proof.

    Spec: 3.5.4 createDisclosureData
    https://www.w3.org/TR/vc-di-ecdsa/#createdisclosuredata
    """
    # 1: the base proof value
    base = parse_base_proof_value(proof.get("proofValue"), PROOF_GENERATION_ERROR)
    if not base.mandatory_pointers and not selective_pointers:
        raise _error(PROOF_GENERATION_ERROR, "nothing is selected for disclosure")
    # 2: labelMapFactoryFunction from the HMAC key
    factory = sd.create_hmac_id_label_map_function(base.hmac_key)
    # 3, 4: combinedPointers and the group definitions
    combined_pointers = base.mandatory_pointers + list(selective_pointers)
    group_definitions = {
        "mandatory": base.mandatory_pointers,
        "selective": list(selective_pointers),
        "combined": combined_pointers,
    }
    # 5: canonicalize and group
    grouped = _group(document, factory, group_definitions, PROOF_GENERATION_ERROR)
    mandatory = grouped.groups["mandatory"]
    selective = grouped.groups["selective"]
    combined = grouped.groups["combined"]
    # 6, 7: mandatoryIndexes, relative to the combined N-Quads
    mandatory_indexes = [
        relative
        for relative, absolute in enumerate(combined.matching)
        if absolute in mandatory.matching
    ]
    # 8, 9: the signatures of the selected non-mandatory N-Quads. The base
    # signatures are in the order of the non-mandatory absolute indexes
    non_mandatory_indexes = list(mandatory.non_matching)
    if len(non_mandatory_indexes) != len(base.signatures):
        raise _error(
            PROOF_GENERATION_ERROR,
            "the base proof signatures do not match the document's N-Quads",
        )
    filtered_signatures = [
        signature
        for index, signature in zip(non_mandatory_indexes, base.signatures, strict=True)
        if index in selective.matching
    ]
    # 10: revealDocument
    reveal_document = _select(combined_pointers, document)
    # 11, 12: the canonical labels a verifier will see, and their HMAC labels
    _, canonical_id_map = sd.canonicalize_nquads(combined.deskolemized_nquads)
    verifier_label_map = {
        verifier_label: grouped.label_map[input_label]
        for input_label, verifier_label in canonical_id_map.items()
    }
    # 13
    return DisclosureData(
        base.base_signature,
        base.public_key,
        filtered_signatures,
        verifier_label_map,
        mandatory_indexes,
        reveal_document,
    )


def compress_label_map(label_map: dict[str, str]) -> dict[int, bytes]:
    """Compress a label map: "c14nN" -> N, "u" + base64url -> bytes.

    Spec: 3.5.5 compressLabelMap
    https://www.w3.org/TR/vc-di-ecdsa/#compresslabelmap
    """
    return {
        int(k.removeprefix("c14n")): sd.b64url_decode(v[1:]) for k, v in label_map.items()
    }


def decompress_label_map(compressed_label_map: dict) -> dict[str, str]:
    """Decompress a label map.

    Spec: 3.5.6 decompressLabelMap
    https://www.w3.org/TR/vc-di-ecdsa/#decompresslabelmap
    """
    return {
        f"c14n{k}": "u" + sd.b64url(_tag64(v)) for k, v in compressed_label_map.items()
    }


def serialize_derived_proof_value(
    base_signature: bytes,
    public_key: bytes,
    signatures: list[bytes],
    label_map: dict[str, str],
    mandatory_indexes: list[int],
) -> str:
    """Serialize a derived proof value.

    Spec: 3.5.7 serializeDerivedProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#serializederivedproofvalue
    """
    # 1: compressedLabelMap; 2: the header; 3: CBOR; 4: base64url, header u
    components = [
        base_signature,
        public_key,
        signatures,
        compress_label_map(label_map),
        mandatory_indexes,
    ]
    return "u" + sd.b64url(DERIVED_PROOF_HEADER + cbor2.dumps(components))


@dataclass
class DerivedProofValue:
    """The components of a derived proof value."""

    base_signature: bytes
    public_key: bytes
    signatures: list[bytes]
    label_map: dict[str, str]
    mandatory_indexes: list[int]


def parse_derived_proof_value(proof_value: str) -> DerivedProofValue:
    """Parse a derived proof value.

    Spec: 3.5.8 parseDerivedProofValue
    https://www.w3.org/TR/vc-di-ecdsa/#parsederivedproofvalue
    """
    error_type = PROOF_VERIFICATION_ERROR
    # 1, 2: base64url, then the derived proof header
    payload = _proof_bytes(proof_value, DERIVED_PROOF_HEADER, error_type)
    # 3: the CBOR components
    base_signature, public_key, signatures, compressed, indexes = _cbor_array(
        payload, 5, error_type
    )
    if not isinstance(signatures, list):
        raise _error(error_type, "proofValue signatures are not an array")
    if not isinstance(compressed, dict) or not all(
        isinstance(k, int) and isinstance(_tag64(v), bytes) for k, v in compressed.items()
    ):
        raise _error(error_type, "proofValue label map is not integers to bytes")
    if not isinstance(indexes, list) or not all(
        isinstance(i, int) and not isinstance(i, bool) for i in indexes
    ):
        raise _error(error_type, "proofValue mandatoryIndexes are not integers")
    # 4: decompress the label map; 5
    return DerivedProofValue(
        _check_bytes(base_signature, SIGNATURE_SIZE, "baseSignature", error_type),
        _check_bytes(public_key, PUBLIC_KEY_SIZE, "publicKey", error_type),
        [_check_bytes(s, None, "a signature", error_type) for s in signatures],
        decompress_label_map(compressed),
        indexes,
    )


@dataclass
class VerifyData:
    """The data a derived proof is verified with (3.5.9 createVerifyData)."""

    base_signature: bytes
    proof_hash: bytes
    public_key: bytes
    signatures: list[bytes]
    non_mandatory: list[str]
    mandatory_hash: bytes


def create_verify_data(document: dict, proof: dict) -> VerifyData:
    """Create the data needed to verify a derived proof.

    ``document`` is the secured document without its proof.

    Spec: 3.5.9 createVerifyData
    https://www.w3.org/TR/vc-di-ecdsa/#createverifydata
    """
    # 1-3: proofHash, of the canonical proof configuration
    proof_config = {k: v for k, v in proof.items() if k != "proofValue"}
    proof_config["@context"] = document.get("@context")
    proof_hash = sha256(canonize(proof_config, PROOF_VERIFICATION_ERROR).encode("utf-8"))
    # 4: the derived proof value
    derived = parse_derived_proof_value(proof.get("proofValue"))
    # 5: labelMapFactoryFunction from the label map
    factory = sd.create_label_map_function(derived.label_map)
    # 6: canonical N-Quads with the HMAC labels
    try:
        nquads, _ = sd.label_replacement_canonicalize_json_ld(document, factory)
    except (JsonLdError, KeyError, TypeError, ValueError) as error:
        raise _jsonld_problem(error, PROOF_VERIFICATION_ERROR) from error
    # 7-9: mandatory and non-mandatory N-Quads
    if any(i < 0 or i >= len(nquads) for i in derived.mandatory_indexes):
        raise _error(PROOF_VERIFICATION_ERROR, "a mandatory index is out of range")
    mandatory_indexes = set(derived.mandatory_indexes)
    mandatory = [nq for i, nq in enumerate(nquads) if i in mandatory_indexes]
    non_mandatory = [nq for i, nq in enumerate(nquads) if i not in mandatory_indexes]
    # 10: mandatoryHash
    mandatory_hash = sd.hash_mandatory_nquads(mandatory, hashlib.sha256)
    # 11
    return VerifyData(
        derived.base_signature,
        proof_hash,
        derived.public_key,
        derived.signatures,
        non_mandatory,
        mandatory_hash,
    )


# 3.6 ecdsa-sd-2023 Algorithms


async def create_base_proof(
    unsecured_document: dict, options: dict, signer: Signer
) -> dict:
    """Create a base proof.

    ``options.mandatoryPointers`` (a list of JSON Pointers) is an input of
    the transformation; it is not a proof property, so it is left out of
    the proof.

    Spec: 3.6.1 Create Base Proof (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#create-base-proof-ecdsa-sd-2023
    """
    signer_key_type(signer, KEY_TYPES)
    proof_options = {k: v for k, v in options.items() if k != "mandatoryPointers"}
    # 1: proof is a clone of the options
    proof = copy.deepcopy(proof_options)
    # 2: proofConfig
    proof_config = base_proof_configuration(proof_options, unsecured_document)
    # 3: transformedData
    transformed_data = base_proof_transformation(unsecured_document, options)
    # 4: hashData
    hash_data = base_proof_hashing(transformed_data, proof_config)
    # 5: proof.proofValue
    proof["proofValue"] = base_proof_serialization(hash_data, options, signer)
    # 6
    return proof


@dataclass
class TransformedData:
    """The output of 3.6.2 Base Proof Transformation."""

    mandatory_pointers: list[str]
    mandatory: dict[int, str]
    non_mandatory: dict[int, str]
    hmac_key: bytes


def base_proof_transformation(
    unsecured_document: dict, options: dict, hmac_key: bytes | None = None
) -> TransformedData:
    """Transform a document for a base proof.

    ``hmac_key`` is for test vectors; by default a new random key is used.

    Spec: 3.6.2 Base Proof Transformation (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-transformation-ecdsa-sd-2023
    """
    # "The transformation options MUST contain a type identifier for the
    # cryptographic suite (type), a cryptosuite identifier (cryptosuite)"
    if options.get("type") != DATA_INTEGRITY_PROOF or options.get("cryptosuite") != (
        CRYPTOSUITE
    ):
        raise _error(
            PROOF_TRANSFORMATION_ERROR,
            f"options are not a DataIntegrityProof with cryptosuite {CRYPTOSUITE}",
        )
    # "... and an array of mandatory JSON pointers (mandatoryPointers)"
    mandatory_pointers = options.get("mandatoryPointers", [])
    if not isinstance(mandatory_pointers, list) or not all(
        isinstance(p, str) for p in mandatory_pointers
    ):
        raise _error(
            PROOF_TRANSFORMATION_ERROR,
            "options.mandatoryPointers is not a list of strings",
        )
    # 1, 2: hmac, with a new random key the size of the SHA-256 digest
    hmac_key = hmac_key if hmac_key is not None else os.urandom(HMAC_KEY_SIZE)
    factory = sd.create_hmac_id_label_map_function(hmac_key)
    # 3-5: the mandatory group
    grouped = _group(
        unsecured_document,
        factory,
        {"mandatory": mandatory_pointers},
        PROOF_TRANSFORMATION_ERROR,
    )
    group = grouped.groups["mandatory"]
    # 6
    return TransformedData(
        list(mandatory_pointers), group.matching, group.non_matching, hmac_key
    )


@dataclass
class HashData:
    """The output of 3.6.3 Base Proof Hashing."""

    proof_hash: bytes
    mandatory_pointers: list[str]
    mandatory_hash: bytes
    non_mandatory: list[str]
    hmac_key: bytes


def base_proof_hashing(
    transformed_document: TransformedData, canonical_proof_config: str
) -> HashData:
    """Hash a transformed document for a base proof.

    Spec: 3.6.3 Base Proof Hashing (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-hashing-ecdsa-sd-2023
    """
    # 1: proofHash
    proof_hash = sha256(canonical_proof_config.encode("utf-8"))
    # 2: mandatoryHash, of the mandatory N-Quads in index order
    mandatory_hash = sd.hash_mandatory_nquads(
        list(transformed_document.mandatory.values()), hashlib.sha256
    )
    # 3
    return HashData(
        proof_hash,
        transformed_document.mandatory_pointers,
        mandatory_hash,
        list(transformed_document.non_mandatory.values()),
        transformed_document.hmac_key,
    )


def base_proof_configuration(options: dict, unsecured_document: dict) -> str:
    """Build the canonical proof configuration for a base proof.

    Spec: 3.6.4 Base Proof Configuration (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-configuration-ecdsa-sd-2023
    """
    # 1: a clone of the options
    proof_config = copy.deepcopy(options)
    # 2: type and cryptosuite
    if (
        proof_config.get("type") != DATA_INTEGRITY_PROOF
        or proof_config.get("cryptosuite") != CRYPTOSUITE
    ):
        raise _error(
            PROOF_GENERATION_ERROR,
            f"proof is not a DataIntegrityProof with cryptosuite {CRYPTOSUITE}",
        )
    # 3: created is a valid datetime
    if "created" in proof_config and not is_datetime(proof_config["created"]):
        raise _error(
            PROOF_GENERATION_ERROR,
            "proof created is not a valid [XMLSCHEMA11-2] datetime",
        )
    # 4: the document's @context
    proof_config["@context"] = unsecured_document.get("@context")
    # 5, 6
    return canonize(proof_config, PROOF_GENERATION_ERROR)


def base_proof_serialization(
    hash_data: HashData,
    options: dict,
    signer: Signer,
    proof_scoped_key: Key | None = None,
) -> str:
    """Sign and serialize a base proof.

    ``proof_scoped_key`` is for test vectors; by default a new P-256 key is
    generated and dropped once the proof is made.

    Spec: 3.6.5 Base Proof Serialization (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#base-proof-serialization-ecdsa-sd-2023
    """
    # "The proof options MUST contain a type identifier for the
    # cryptographic suite (type) and MAY contain a cryptosuite identifier"
    if options.get("type") != DATA_INTEGRITY_PROOF:
        raise _error(PROOF_GENERATION_ERROR, "options.type is not DataIntegrityProof")
    # 1: proofScopedKeyPair
    key = proof_scoped_key or Key.generate(KeyAlg.P256)
    # 2: signatures, one per non-mandatory N-Quad, in order
    signatures = [
        key.sign_message(nquad.encode("utf-8")) for nquad in hash_data.non_mandatory
    ]
    # 3: publicKey, the Multikey bytes of the proof-scoped key
    public_key = multikey.multikey_bytes(multikey.P256, key.get_public_bytes())
    # 4: toSign
    to_sign = serialize_sign_data(
        hash_data.proof_hash, public_key, hash_data.mandatory_hash
    )
    # 5: baseSignature, with the issuer's key
    base_signature = signer.sign(to_sign)
    # 6: proofValue
    return serialize_base_proof_value(
        base_signature,
        public_key,
        hash_data.hmac_key,
        signatures,
        hash_data.mandatory_pointers,
    )


async def add_derived_proof(document: dict, selective_pointers: list[str]) -> dict:
    """Derive a proof that reveals only the selected claims.

    ``document`` is the secured document with its ecdsa-sd-2023 base proof.

    Spec: 3.6.6 Add Derived Proof (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#add-derived-proof-ecdsa-sd-2023
    """
    proof = _base_proof(document)
    if not isinstance(selective_pointers, list) or not all(
        isinstance(p, str) for p in selective_pointers
    ):
        raise _error(PROOF_GENERATION_ERROR, "selectivePointers is not a list of strings")
    unsecured = {k: v for k, v in document.items() if k != "proof"}
    # 1: the disclosure data
    data = create_disclosure_data(unsecured, proof, selective_pointers)
    # 2: newProof, a copy of the base proof
    new_proof = copy.deepcopy(proof)
    new_proof.pop("@context", None)
    # 3: newProof.proofValue
    new_proof["proofValue"] = serialize_derived_proof_value(
        data.base_signature,
        data.public_key,
        data.signatures,
        data.label_map,
        data.mandatory_indexes,
    )
    # 4, 5: the reveal document with the new proof
    reveal_document = data.reveal_document
    reveal_document["proof"] = new_proof
    return reveal_document


async def verify_derived_proof(
    unsecured_document: dict, proof: dict, *, profile=None
) -> CryptosuiteResult:
    """Verify a derived proof.

    ``unsecured_document`` is the secured document without the proof being
    verified (step 1); ``proof`` is securedDocument.proof.

    Spec: 3.6.7 Verify Derived Proof (ecdsa-sd-2023)
    https://www.w3.org/TR/vc-di-ecdsa/#verify-derived-proof-ecdsa-sd-2023
    """
    try:
        if proof.get("type") != DATA_INTEGRITY_PROOF or proof.get("cryptosuite") != (
            CRYPTOSUITE
        ):
            raise _error(
                PROOF_VERIFICATION_ERROR,
                f"proof is not a DataIntegrityProof with cryptosuite {CRYPTOSUITE}",
            )
        # 1, 2: unsecuredDocument and the verify data
        unsecured_document = copy.deepcopy(unsecured_document)
        data = create_verify_data(unsecured_document, proof)
        # 3: "If the length of signatures does not match the length of
        # nonMandatory, an error MUST be raised"
        if len(data.signatures) != len(data.non_mandatory):
            raise _error(
                PROOF_VERIFICATION_ERROR,
                f"{len(data.signatures)} signatures for "
                f"{len(data.non_mandatory)} non-mandatory N-Quads",
            )
        # 4: toVerify
        to_verify = serialize_sign_data(
            data.proof_hash, data.public_key, data.mandatory_hash
        )
        # 5: verificationResult of the base signature, with the issuer key
        issuer_key = await retrieve_key(proof, profile=profile, key_types=KEY_TYPES)
        verified = verify_signature(issuer_key, to_verify, data.base_signature)
        # 6: each signature against its non-mandatory N-Quad, with the
        # proof-scoped key
        scoped = multikey.decode_multikey(data.public_key)
        if scoped is None or scoped[0] != multikey.P256:
            raise _error(PROOF_VERIFICATION_ERROR, "publicKey is not a P-256 Multikey")
        scoped_key = PublicKey(multikey.P256, scoped[1], {}, {})
        for signature, nquad in zip(data.signatures, data.non_mandatory, strict=True):
            verified = verify_signature(
                scoped_key, nquad.encode("utf-8"), signature
            ) and (verified)
    except ProblemError as error:
        return CryptosuiteResult(verified=False, errors=[error.problem()])
    # 7
    if not verified:
        return CryptosuiteResult(
            verified=False,
            errors=[
                _error(
                    PROOF_VERIFICATION_ERROR, "the ECDSA-SD signatures do not verify"
                ).problem()
            ],
        )
    return CryptosuiteResult(verified=True, verified_document=unsecured_document)


def _base_proof(document: dict) -> dict:
    """The document's one ecdsa-sd-2023 proof."""
    proofs = document.get("proof")
    proofs = proofs if isinstance(proofs, list) else [proofs]
    found = [
        p
        for p in proofs
        if isinstance(p, dict)
        and p.get("type") == DATA_INTEGRITY_PROOF
        and p.get("cryptosuite") == CRYPTOSUITE
    ]
    if len(found) != 1:
        raise _error(
            PROOF_GENERATION_ERROR,
            f"the document has {len(found)} {CRYPTOSUITE} proofs, not one",
        )
    return found[0]


def _jsonld_problem(error: Exception, error_type: str) -> ProblemError:
    if isinstance(error, jsonld.SafeModeError):
        return _error(DATA_LOSS_DETECTION_ERROR, str(error))
    return _error(error_type, f"JSON-LD processing failed: {error!r}")


def _group(document, factory, group_definitions, error_type: str) -> sd.Grouped:
    """canonicalizeAndGroup, with errors mapped to problem types."""
    try:
        return sd.canonicalize_and_group(document, factory, group_definitions)
    except sd.PointerError as error:
        # 3.4.12 selectPaths: a pointer that does not match "SHOULD convey
        # an error type of PROOF_GENERATION_ERROR"
        raise _error(PROOF_GENERATION_ERROR, str(error)) from error
    except (JsonLdError, KeyError, TypeError, ValueError) as error:
        raise _jsonld_problem(error, error_type) from error


def _select(pointers, document) -> dict:
    try:
        return sd.select_json_ld(pointers, document)
    except sd.PointerError as error:
        raise _error(PROOF_GENERATION_ERROR, str(error)) from error
