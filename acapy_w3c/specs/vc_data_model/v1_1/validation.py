"""Conforming document checks for VC 1.1 credentials and presentations.

Spec: VC Data Model v1.1, 4. Basic Concepts and 5. Advanced Concepts
https://www.w3.org/TR/vc-data-model-1.1/

"Conforming processors MUST produce errors when non-conforming documents
are consumed" (1.4 Conformance). Each check names the sentence it applies;
problems are MALFORMED_VALUE_ERROR, as for VC Data Model v2.0. The helpers
for identifiers and typed objects are shared with the v2.0 checks.
"""

import re
from datetime import datetime, timezone

from pyld.jsonld import JsonLdError

from ....common import jsonld
from ..v2_0.validation import (
    Problems,
    as_list,
    check_id,
    check_type,
    check_typed_objects,
    is_url,
)

BASE_CONTEXT = jsonld.CREDENTIALS_V1

# [XMLSCHEMA11-2] dateTime: "combined date-time"; the timezone is optional
DATETIME = re.compile(
    r"-?([1-9][0-9]{3,}|0[0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?|(24:00:00(\.0+)?))"
    r"(Z|(\+|-)((0[0-9]|1[0-3]):[0-5][0-9]|14:00))?"
)


def is_v1_1(document) -> bool:
    """Whether a document's first @context is the VC 1.1 base context."""
    if not isinstance(document, dict):
        return False
    items = as_list(document.get("@context"))
    return bool(items) and items[0] == BASE_CONTEXT


def parse_datetime(value: str) -> datetime:
    """An [XMLSCHEMA11-2] dateTime as an aware datetime; no timezone is UTC."""
    text = value.replace("Z", "+00:00")
    if "T24:00:00" in text:
        text = text.replace("T24:00:00", "T23:59:59")
    head, fraction, zone = re.match(r"(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)", text).groups()
    moment = datetime.fromisoformat(head + (fraction or "")[:7] + zone)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def check_context(document: dict, problems: Problems) -> None:
    """4.1 Contexts."""
    # "Verifiable credentials and verifiable presentations MUST include a
    # @context property."
    if "@context" not in document:
        problems.add("@context", "is missing")
        return
    items = as_list(document["@context"])
    # "The value of the @context property MUST be an ordered set where the
    # first item is a URI with the value
    # https://www.w3.org/2018/credentials/v1."
    if not items or items[0] != BASE_CONTEXT:
        problems.add("@context", f"the first item is not {BASE_CONTEXT}")
    # "Subsequent items in the array MUST express context information and be
    # composed of any combination of URIs or objects."
    for index, item in enumerate(items[1:], 1):
        if isinstance(item, str):
            if not is_url(item):
                problems.add(f"@context[{index}]", f"{item!r} is not a URI")
            elif jsonld.known_context(item) is None:
                problems.add(
                    f"@context[{index}]", f"{item} is not a context this verifier knows"
                )
        elif not isinstance(item, dict):
            problems.add(f"@context[{index}]", "is not a URI or an object")


def check_types(document: dict, required: str, problems: Problems) -> None:
    """4.3 Types."""
    # "Verifiable credentials and verifiable presentations MUST have a type
    # property." The table of objects that MUST have a type lists
    # VerifiableCredential and VerifiablePresentation.
    if "type" not in document:
        problems.add("type", "is missing")
    else:
        check_type(document["type"], "type", problems, required)


def check_issuer(document: dict, problems: Problems) -> None:
    """4.5 Issuer."""
    # "A verifiable credential MUST have an issuer property."
    if "issuer" not in document:
        problems.add("issuer", "is missing")
        return
    issuer = document["issuer"]
    # "The value of the issuer property MUST be either a URI or an object
    # containing an id property."
    if isinstance(issuer, dict):
        if "id" not in issuer:
            problems.add("issuer.id", "is missing")
        else:
            check_id(issuer["id"], "issuer.id", problems)
    elif not is_url(issuer):
        problems.add("issuer", f"{issuer!r} is not a URI or an object with an id")


def check_credential_subject(document: dict, problems: Problems) -> None:
    """4.4 Credential Subject."""
    # "A verifiable credential MUST have a credentialSubject property."
    if "credentialSubject" not in document:
        problems.add("credentialSubject", "is missing")
        return
    value = document["credentialSubject"]
    subjects = as_list(value)
    if not subjects:
        problems.add("credentialSubject", "is empty")
    for index, subject in enumerate(subjects):
        path = (
            f"credentialSubject[{index}]"
            if isinstance(value, list)
            else "credentialSubject"
        )
        if not isinstance(subject, dict):
            problems.add(path, "is not an object")
        elif "id" in subject:
            # 4.2 Identifiers: "The value of the id property MUST be a URI."
            check_id(subject["id"], f"{path}.id", problems)


def check_date(document: dict, name: str, problems: Problems) -> None:
    """A property whose value MUST be an [XMLSCHEMA11-2] date-time string."""
    value = document[name]
    if not isinstance(value, str) or not DATETIME.fullmatch(value):
        problems.add(name, f"{value!r} is not an XML Schema dateTime")


def check_dates(document: dict, problems: Problems) -> None:
    """4.6 Issuance Date and 4.8 Expiration."""
    # "A credential MUST have an issuanceDate property. The value of the
    # issuanceDate property MUST be a string value of an [XMLSCHEMA11-2]
    # combined date-time string"
    if "issuanceDate" not in document:
        problems.add("issuanceDate", "is missing")
    else:
        check_date(document, "issuanceDate", problems)
    # "If present, the value of the expirationDate property MUST be a string
    # value of an [XMLSCHEMA11-2] date-time"
    if "expirationDate" in document:
        check_date(document, "expirationDate", problems)


def check_status(document: dict, problems: Problems) -> None:
    """4.9 Status: "id property, which MUST be a URI" and a type."""
    check_typed_objects(document, "credentialStatus", problems)
    for index, entry in enumerate(as_list(document.get("credentialStatus", []))):
        if isinstance(entry, dict) and "id" not in entry:
            problems.add(f"credentialStatus[{index}].id", "is missing")


def check_with_id(document: dict, name: str, problems: Problems) -> None:
    """Objects that MUST specify their type and an id that is a URI."""
    check_typed_objects(document, name, problems)
    for index, entry in enumerate(as_list(document.get(name, []))):
        if isinstance(entry, dict) and "id" not in entry:
            problems.add(f"{name}[{index}].id", "is missing")


def check_json_ld(document: dict, problems: Problems) -> None:
    """The document is processable JSON-LD.

    4.1 Contexts and 5.3.1 Semantic Interoperability: "JSON-LD-based processors
    MUST produce an error when a JSON-LD context redefines any term in the
    active context." Unlike VC Data Model v2.0, v1.1 does not require every
    term to be defined, so undefined terms are not refused here (RDF
    canonicalizing cryptosuites still refuse them when securing).
    """
    try:
        jsonld.expand(document, safe=False)
    except (JsonLdError, KeyError, TypeError, ValueError) as error:
        problems.add("@context", f"JSON-LD processing failed: {error!r}")


def credential_problems(document, *, json_ld: bool = True) -> list[dict]:
    """The reasons a document is not a conforming VC 1.1 credential."""
    problems = Problems()
    if not isinstance(document, dict):
        problems.add("", "a verifiable credential is a JSON object")
        return problems
    check_context(document, problems)
    # 4.2 Identifiers: "The value of the id property MUST be a single URI."
    if "id" in document:
        check_id(document["id"], "id", problems)
    check_types(document, "VerifiableCredential", problems)
    check_credential_subject(document, problems)
    check_issuer(document, problems)
    check_dates(document, problems)
    check_status(document, problems)
    # 5.4 Data Schemas: "Each credentialSchema MUST specify its type ... and
    # an id property that MUST be a URI identifying the schema file."
    check_with_id(document, "credentialSchema", problems)
    # 5.5 Refreshing: "Each refreshService value MUST specify its type ...
    # and its id, which is the URI of the service."
    check_with_id(document, "refreshService", problems)
    # 5.6 Terms of Use: "Each termsOfUse value MUST specify its type"; 5.7
    # Evidence: "Each evidence scheme is identified by its type."
    for name in ("termsOfUse", "evidence"):
        check_typed_objects(document, name, problems)
    if json_ld and not problems:
        check_json_ld(document, problems)
    return problems


def presentation_problems(document, *, json_ld: bool = True) -> list[dict]:
    """The reasons a document is not a conforming VC 1.1 presentation."""
    problems = Problems()
    if not isinstance(document, dict):
        problems.add("", "a verifiable presentation is a JSON object")
        return problems
    check_context(document, problems)
    if "id" in document:
        check_id(document["id"], "id", problems)
    check_types(document, "VerifiablePresentation", problems)
    # 4.10 Presentations: holder "is expected to be a URI"; it is checked as
    # an identifier when it is a string
    holder = document.get("holder")
    if isinstance(holder, str):
        check_id(holder, "holder", problems)
    # "If present, the value of the verifiableCredential property MUST be
    # constructed from one or more verifiable credentials"
    value = document.get("verifiableCredential")
    if value is not None:
        items = as_list(value)
        if not items:
            problems.add("verifiableCredential", "is empty")
        for index, item in enumerate(items):
            path = f"verifiableCredential[{index}]"
            if not isinstance(item, dict):
                problems.add(path, "is not a verifiable credential object")
                continue
            for entry in credential_problems(item, json_ld=False):
                entry = dict(entry)
                entry["path"] = f"{path}.{entry['path']}"
                entry["detail"] = f"{path}.{entry['detail']}"
                problems.append(entry)
    check_typed_objects(document, "termsOfUse", problems)
    if json_ld and not problems:
        check_json_ld(document, problems)
    return problems
