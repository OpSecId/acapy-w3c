"""Conforming document checks for verifiable credentials and presentations.

Spec: VC Data Model v2.0, 4. Basic Concepts and 5. Advanced Concepts
https://www.w3.org/TR/vc-data-model-2.0/

Each check names the sentence it applies. A document that fails a check is
not a conforming document: issuers refuse to secure it, and verifiers report
MALFORMED_VALUE_ERROR (7.1 Verification).
"""

import base64
import hashlib
import re
from datetime import datetime, timezone

from pyld.jsonld import JsonLdError

from ....common import jsonld
from ....common.problems import MALFORMED_VALUE_ERROR, problem

BASE_CONTEXT = jsonld.CREDENTIALS_V2
UNDEFINED_TERMS_CONTEXT = jsonld.UNDEFINED_TERMS_V2

# 4.9 / 11.? dateTimeStamp: the regular expression in Section 5.4 (Example 32)
DATETIME_STAMP = re.compile(
    r"-?([1-9][0-9]{3,}|0[0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?|(24:00:00(\.0+)?))"
    r"(Z|(\+|-)((0[0-9]|1[0-3]):[0-5][0-9]|14:00))"
)

# 11.1 Language and Base Direction: the keys of a language value object
LANGUAGE_VALUE_KEYS = {"@value", "@language", "@direction"}
DIRECTIONS = {"ltr", "rtl"}


class Problems(list):
    """Collected MALFORMED_VALUE_ERROR problem details."""

    def add(self, path: str, detail: str) -> None:
        """Record a problem with the property path."""
        entry = problem(MALFORMED_VALUE_ERROR, f"{path}: {detail}")
        entry["path"] = path
        self.append(entry)


def is_url(value) -> bool:
    """Whether a value is a URL string (an absolute IRI)."""
    return jsonld.is_absolute_iri(value) and not value.startswith("_:")


def as_list(value) -> list:
    """A value as a list (a single value is a list of one)."""
    return value if isinstance(value, list) else [value]


def check_context(document: dict, problems: Problems) -> None:
    """4.3 Contexts."""
    # "Verifiable credentials and verifiable presentations MUST include a
    # @context property."
    if "@context" not in document:
        problems.add("@context", "is missing")
        return
    context = document["@context"]
    # "The value of the @context property MUST be an ordered set where the
    # first item is a URL with the value https://www.w3.org/ns/credentials/v2."
    items = as_list(context)
    if not items or items[0] != BASE_CONTEXT:
        problems.add("@context", f"the first item is not {BASE_CONTEXT}")
    # "Subsequent items in the ordered set MUST be composed of any
    # combination of URLs and objects, where each is processable as a JSON-LD
    # Context."
    for index, item in enumerate(items[1:], 1):
        if isinstance(item, str):
            if not is_url(item):
                problems.add(f"@context[{index}]", f"{item!r} is not a URL")
            elif jsonld.known_context(item) is None:
                problems.add(
                    f"@context[{index}]", f"{item} is not a context this verifier knows"
                )
        elif not isinstance(item, dict):
            problems.add(f"@context[{index}]", "is not a URL or an object")


def check_id(value, path: str, problems: Problems) -> None:
    """4.4 Identifiers: "If present, id property's value MUST be a single URL"."""
    if not is_url(value):
        problems.add(path, f"{value!r} is not a single URL")


def check_type(value, path: str, problems: Problems, required: str | None = None) -> None:
    """4.5 Types: one or more terms and absolute URL strings."""
    values = as_list(value)
    if not values or not all(isinstance(v, str) and v for v in values):
        problems.add(path, "is not one or more terms or URLs")
        return
    if required is not None and required not in values:
        problems.add(path, f"does not include {required}")


def check_typed_objects(document: dict, name: str, problems: Problems, *, id_url=True):
    """Objects of a property that MUST each have a type (and an optional URL id)."""
    if name not in document:
        return
    values = as_list(document[name])
    if not values:
        problems.add(name, "is empty")
    for index, item in enumerate(values):
        path = f"{name}[{index}]" if isinstance(document[name], list) else name
        if not isinstance(item, dict):
            problems.add(path, "is not an object")
            continue
        if "type" not in item:
            problems.add(f"{path}.type", "is missing")
        else:
            check_type(item["type"], f"{path}.type", problems)
        if id_url and "id" in item:
            check_id(item["id"], f"{path}.id", problems)


def check_language_value(value, path: str, problems: Problems) -> None:
    """A string, a language value object, or a list of them (11.1)."""
    for index, item in enumerate(as_list(value)):
        item_path = f"{path}[{index}]" if isinstance(value, list) else path
        if isinstance(item, str):
            continue
        if not isinstance(item, dict) or not isinstance(item.get("@value"), str):
            problems.add(item_path, "is not a string or a language value object")
            continue
        extra = set(item) - LANGUAGE_VALUE_KEYS
        if extra:
            problems.add(
                item_path,
                "a language value object has only @value, @language and @direction; "
                f"found {', '.join(sorted(extra))}",
            )
        if "@language" in item and not isinstance(item["@language"], str):
            problems.add(f"{item_path}.@language", "is not a string")
        if "@direction" in item and item["@direction"] not in DIRECTIONS:
            problems.add(f"{item_path}.@direction", "is not ltr or rtl")


def check_names(document: dict, path: str, problems: Problems) -> None:
    """4.6 Names and Descriptions."""
    for name in ("name", "description"):
        if name in document:
            prefix = f"{path}.{name}" if path else name
            check_language_value(document[name], prefix, problems)


def parse_datetime(value: str) -> datetime:
    """A dateTimeStamp as an aware datetime."""
    text = value.replace("Z", "+00:00")
    if "T24:00:00" in text:
        text = text.replace("T24:00:00", "T23:59:59")
    match = re.match(r"(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)", text)
    head, fraction, zone = match.groups()
    fraction = (fraction or "")[:7]
    return datetime.fromisoformat(head + fraction + zone).astimezone(timezone.utc)


def check_validity_period(document: dict, problems: Problems) -> None:
    """4.9 Validity Period."""
    values = {}
    for name in ("validFrom", "validUntil"):
        if name in document:
            # "If present, the value of the ... property MUST be a
            # [XMLSCHEMA11-2] dateTimeStamp string value"
            value = document[name]
            if not isinstance(value, str) or not DATETIME_STAMP.fullmatch(value):
                problems.add(name, f"{value!r} is not an XML Schema dateTimeStamp")
            else:
                values[name] = parse_datetime(value)
    # "the validFrom value MUST express a point in time that is temporally
    # the same or earlier than the point in time expressed by the validUntil
    # value" (and the converse for validUntil)
    if len(values) == 2 and values["validFrom"] > values["validUntil"]:
        problems.add("validFrom", "is later than validUntil")


def check_credential_subject(document: dict, problems: Problems) -> None:
    """4.8 Credential Subject."""
    # "A verifiable credential MUST contain a credentialSubject property."
    if "credentialSubject" not in document:
        problems.add("credentialSubject", "is missing")
        return
    value = document["credentialSubject"]
    subjects = as_list(value)
    if not subjects:
        problems.add("credentialSubject", "is empty")
    # "each object MUST be the subject of one or more claims"
    for index, subject in enumerate(subjects):
        path = (
            f"credentialSubject[{index}]"
            if isinstance(value, list)
            else ("credentialSubject")
        )
        if not isinstance(subject, dict):
            problems.add(path, "is not an object")
        elif not subject:
            problems.add(path, "is not the subject of any claim")
        elif "id" in subject:
            check_id(subject["id"], f"{path}.id", problems)


def check_issuer(document: dict, problems: Problems) -> None:
    """4.7 Issuer."""
    # "A verifiable credential MUST have an issuer property."
    if "issuer" not in document:
        problems.add("issuer", "is missing")
        return
    issuer = document["issuer"]
    # "The value of the issuer property MUST be either a URL or an object
    # containing an id property whose value is a URL"
    if isinstance(issuer, dict):
        if not is_url(issuer.get("id")):
            problems.add("issuer.id", "is not a URL")
        check_names(issuer, "issuer", problems)
    elif not is_url(issuer):
        problems.add("issuer", f"{issuer!r} is not a URL or an object with a URL id")


def check_related_resource(document: dict, problems: Problems) -> None:
    """5.3 Integrity of Related Resources."""
    if "relatedResource" not in document:
        return
    resources = as_list(document["relatedResource"])
    ids = []
    for index, resource in enumerate(resources):
        path = f"relatedResource[{index}]"
        if not isinstance(resource, dict):
            problems.add(path, "is not an object")
            continue
        # "The identifier for the resource is REQUIRED"; "The value MUST be
        # unique among the list of related resource objects."
        if "id" not in resource:
            problems.add(f"{path}.id", "is missing")
        else:
            check_id(resource["id"], f"{path}.id", problems)
            if resource["id"] in ids:
                problems.add(f"{path}.id", "is not unique")
            ids.append(resource["id"])
        # "Each object ... MUST contain at least a digestSRI or a
        # digestMultibase value."
        if "digestSRI" not in resource and "digestMultibase" not in resource:
            problems.add(path, "has no digestSRI or digestMultibase")
            continue
        # "A conforming verifier implementation that makes use of a resource
        # based on the id of a relatedResource object ... MUST compute the
        # digest of the retrieved resource. If the digest provided by the
        # issuer does not match ..., [it] MUST produce an error." The
        # resources this implementation uses are its bundled contexts.
        check_resource_digests(resource, path, problems)


def check_resource_digests(resource: dict, path: str, problems: Problems) -> None:
    """Compare a related resource's digests with a bundled resource, if any."""
    data = jsonld.context_bytes(resource.get("id"))
    if data is not None:
        for name, matches in (
            ("digestSRI", sri_matches),
            ("digestMultibase", multibase_digest_matches),
        ):
            for digest in as_list(resource.get(name, [])):
                if not matches(digest, data):
                    problems.add(
                        f"{path}.{name}",
                        f"does not match the digest of {resource['id']}",
                    )


SRI_HASHES = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}
# Multihash codes: sha2-256 0x12, sha2-512 0x13, sha2-384 0x20
MULTIHASH = {0x12: hashlib.sha256, 0x13: hashlib.sha512, 0x20: hashlib.sha384}


def sri_matches(digest, data: bytes) -> bool:
    """A Subresource Integrity hash-expression (``alg-base64``) matches data."""
    if not isinstance(digest, str) or "-" not in digest:
        return False
    algorithm, value = digest.split("-", 1)
    function = SRI_HASHES.get(algorithm)
    return (
        function is not None
        and base64.b64encode(function(data).digest()).decode() == value.split("?", 1)[0]
    )


def multibase_digest_matches(digest, data: bytes) -> bool:
    """A digestMultibase value matches data.

    VC Data Integrity 2.3: a Multibase-encoded Multihash. The VC Data Model
    2.0 test suite's fixture uses a bare SHA-256 digest (no multihash
    header), so a 32-byte value is also read as SHA-256.
    """
    import base58

    if not isinstance(digest, str) or len(digest) < 2:
        return False
    try:
        if digest[0] == "u":
            raw = base64.urlsafe_b64decode(digest[1:] + "=" * (-len(digest[1:]) % 4))
        elif digest[0] == "z":
            raw = base58.b58decode(digest[1:])
        else:
            return False
    except ValueError:
        return False
    if len(raw) >= 2 and raw[0] in MULTIHASH and raw[1] == len(raw) - 2:
        return MULTIHASH[raw[0]](data).digest() == raw[2:]
    return len(raw) == 32 and hashlib.sha256(data).digest() == raw


def check_json_ld(document: dict, problems: Problems) -> None:
    """Every term maps to a URL (4.5, 5.2): expand in JSON-LD safe mode.

    "If a conforming document does not use JSON-LD Contexts that define all
    terms used, it MUST include the
    https://www.w3.org/ns/credentials/undefined-terms/v2 as the last value in
    the @context property." Redefining a protected term is an error.
    """
    try:
        jsonld.expand(document)
    except jsonld.SafeModeError as error:
        problems.add("@context", f"JSON-LD: {error}")
    except (JsonLdError, KeyError, TypeError, ValueError) as error:
        # pyld 3.3.0 raises KeyError on {"@vocab": null}; any processing
        # failure means the terms do not map to URLs
        problems.add("@context", f"JSON-LD processing failed: {error!r}")


def check_enveloped(item: dict, path: str, expected_type: str, problems: Problems):
    """4.13.2 Enveloped Verifiable Credentials and Presentations."""
    # "The @context property of the object MUST be present and include a
    # context, such as the base context for this specification, that defines
    # at least the id, type, and Enveloped... terms"
    context = item.get("@context")
    if context is None or BASE_CONTEXT not in as_list(context):
        problems.add(f"{path}.@context", f"does not include {BASE_CONTEXT}")
    # "The id value of the object MUST be a data: URL [RFC2397] that
    # expresses a secured verifiable credential"
    if not isinstance(item.get("id"), str) or not re.match(r"data:[^,]*,", item["id"]):
        problems.add(f"{path}.id", "is not a data: URL")
    # "The type value of the object MUST be Enveloped..."
    if item.get("type") != expected_type and as_list(item.get("type")) != [expected_type]:
        problems.add(f"{path}.type", f"is not {expected_type}")


def is_enveloped(item, expected_type: str) -> bool:
    """Whether an object is typed as an enveloped credential or presentation."""
    return isinstance(item, dict) and expected_type in as_list(item.get("type"))


def credential_problems(document, *, json_ld: bool = True) -> list[dict]:
    """The reasons a document is not a conforming verifiable credential."""
    problems = Problems()
    if not isinstance(document, dict):
        problems.add("", "a verifiable credential is a JSON object")
        return problems
    check_context(document, problems)
    if "id" in document:
        check_id(document["id"], "id", problems)
    # 4.5 Types: "Verifiable credentials and verifiable presentations MUST
    # contain a type property"; the credential type is VerifiableCredential
    if "type" not in document:
        problems.add("type", "is missing")
    else:
        check_type(document["type"], "type", problems, "VerifiableCredential")
    check_names(document, "", problems)
    check_issuer(document, problems)
    check_credential_subject(document, problems)
    check_validity_period(document, problems)
    # 4.10 Status: type REQUIRED, id per 4.4
    check_typed_objects(document, "credentialStatus", problems)
    # 4.11 Data Schemas: "Each credentialSchema MUST specify its type ... and
    # an id property that MUST be a URL identifying the schema file."
    check_typed_objects(document, "credentialSchema", problems)
    for index, schema in enumerate(as_list(document.get("credentialSchema", []))):
        if isinstance(schema, dict) and "id" not in schema:
            problems.add(f"credentialSchema[{index}].id", "is missing")
    # 5.3, 5.4 Refreshing ("Each refreshService value MUST specify its
    # type"), 5.5 Terms of Use, 5.6 Evidence
    check_related_resource(document, problems)
    for name in ("refreshService", "termsOfUse", "evidence"):
        check_typed_objects(document, name, problems)
    # 5.? Reserved Extension Points: "implementations MUST specify a type
    # property in the value associated with the reserved property"
    for name in ("confidenceMethod", "renderMethod"):
        check_typed_objects(document, name, problems, id_url=False)
    if json_ld and not problems:
        check_json_ld(document, problems)
    return problems


def check_holder(document: dict, problems: Problems) -> None:
    """4.13: holder, if present, is a URL or an object with a URL id."""
    if "holder" not in document:
        return
    holder = document["holder"]
    if isinstance(holder, dict):
        if not is_url(holder.get("id")):
            problems.add("holder.id", "is not a URL")
    elif not is_url(holder):
        problems.add("holder", f"{holder!r} is not a URL or an object with an id")


def check_presented_credentials(document: dict, problems: Problems) -> None:
    """4.13: each verifiableCredential value is a credential object."""
    for index, item in enumerate(as_list(document.get("verifiableCredential", []))):
        path = f"verifiableCredential[{index}]"
        if not isinstance(item, dict):
            problems.add(path, "is not an object")
        elif is_enveloped(item, "EnvelopedVerifiableCredential"):
            check_enveloped(item, path, "EnvelopedVerifiableCredential", problems)
        else:
            for entry in presented_credential_problems(item):
                entry = dict(entry)
                entry["path"] = f"{path}.{entry['path']}"
                entry["detail"] = f"{path}.{entry['detail']}"
                problems.append(entry)


def presented_credential_problems(item: dict) -> list[dict]:
    """A presented credential's problems, by its own version.

    A VC Data Model v1.1 credential (first @context
    https://www.w3.org/2018/credentials/v1) is checked with the v1.1 rules.
    """
    # Imported here: the v1.1 checks build on this module
    from ..v1_1 import validation as v1_1

    if v1_1.is_v1_1(item):
        return v1_1.credential_problems(item, json_ld=False)
    return credential_problems(item, json_ld=False)


def presentation_problems(document, *, json_ld: bool = True) -> list[dict]:
    """The reasons a document is not a conforming verifiable presentation."""
    problems = Problems()
    if not isinstance(document, dict):
        problems.add("", "a verifiable presentation is a JSON object")
        return problems
    check_context(document, problems)
    # 4.13: "If present, the normative guidance in Section 4.4 Identifiers
    # MUST be followed."
    if "id" in document:
        check_id(document["id"], "id", problems)
    # "The type property MUST be present. ... One value of this property MUST
    # be VerifiablePresentation"
    if "type" not in document:
        problems.add("type", "is missing")
    else:
        check_type(document["type"], "type", problems, "VerifiablePresentation")
    # "If present, the value MUST be either a URL or an object containing an
    # id property."
    check_holder(document, problems)
    # "The value MUST be one or more verifiable credential and/or enveloped
    # verifiable credential objects (the values MUST NOT be non-object
    # values such as numbers, strings, or URLs)."
    check_presented_credentials(document, problems)
    check_names(document, "", problems)
    for name in ("termsOfUse",):
        check_typed_objects(document, name, problems)
    if json_ld and not problems:
        check_json_ld(document, problems)
    return problems
