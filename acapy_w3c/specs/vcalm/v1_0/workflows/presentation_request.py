"""Verifiable presentation requests: their form, and checks on responses.

Spec: VCALM v1.0, 3.4 Requesting a Presentation
https://www.w3.org/TR/vcalm/#requesting-a-presentation

``request_problems`` lists the ways a request breaks the MUST statements of
3.4.1 Verifiable Presentation Request, 3.4.2 Query By Example and 3.4.3.1 The
DID Authentication Query Format; a workflow service refuses a step whose
request has any. ``response_problems`` checks a presentation received in
answer to a request: 3.4.3.2 The DID Authentication Response Format, and the
credentials a QueryByExample asks for.
"""

import re

from ....vc_data_model.v2_0.validation import as_list, is_url

DID_AUTHENTICATION = "DIDAuthentication"
QUERY_BY_EXAMPLE = "QueryByExample"
RECOGNIZED_ENTITY_CREDENTIAL = "RecognizedEntityCredential"
# RFC 7518 6.2.2, 6.3.2, 6.4: members that hold private key material
PRIVATE_JWK_MEMBERS = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
DID_METHOD = re.compile(r"did:([a-z0-9]+):")


def request_problems(request) -> list[str]:
    """The 3.4 MUST statements a verifiable presentation request breaks."""
    if not isinstance(request, dict):
        return ["the verifiable presentation request is not an object"]
    problems = []
    # 3.4.1 query: "A REQUIRED property ... The value MUST be one or more
    # maps where each map MUST define a type property with an associated
    # string value."
    if "query" not in request:
        problems.append("query is missing")
    else:
        queries = as_list(request["query"])
        if not queries:
            problems.append("query has no maps")
        for index, query in enumerate(queries):
            problems.extend(
                f"query[{index}]: {problem}" for problem in query_problems(query)
            )
    for name in ("domain", "challenge"):
        if name in request and not isinstance(request[name], str):
            problems.append(f"{name} is not a string")
    if "acceptedEncryption" in request:
        problems.extend(accepted_encryption_problems(request["acceptedEncryption"]))
    return problems


def query_problems(query) -> list[str]:
    """3.4.1, 3.4.2 and 3.4.3.1 statements about one query."""
    if not isinstance(query, dict):
        return ["is not a map"]
    if not isinstance(query.get("type"), str):
        return ["type is not a string"]
    if query["type"] == QUERY_BY_EXAMPLE:
        return query_by_example_problems(query)
    if query["type"] == DID_AUTHENTICATION:
        return did_authentication_problems(query)
    # VCALM 2.4: "Implementations MUST throw an error if an endpoint receives
    # data ... that it does not understand or know how to process."
    return [
        f"type {query['type']!r} is not a query type this service understands "
        f"({QUERY_BY_EXAMPLE}, {DID_AUTHENTICATION})"
    ]


def query_by_example_problems(query: dict) -> list[str]:
    """3.4.2 Query By Example."""
    problems = []
    # "The credentialQuery property in a QueryByExample query is a single
    # object."
    credential_query = query.get("credentialQuery")
    if not isinstance(credential_query, dict):
        return ["credentialQuery is not a single object"]
    # acceptedIssuers: "Each item MUST be either 1) a [URL] ..., or 2) an
    # object that contains an id property whose value is a [URL] ..., or 3)
    # an object that contains a recognizedIn property that is associated
    # with an object with a type property that is set to
    # RecognizedEntityCredential and an id property with a [URL] value"
    if "acceptedIssuers" in credential_query:
        issuers = credential_query["acceptedIssuers"]
        if not isinstance(issuers, list):
            problems.append("credentialQuery.acceptedIssuers is not an array")
        else:
            for item in flatten(issuers):
                if not accepted_issuer(item):
                    problems.append(
                        f"credentialQuery.acceptedIssuers item {item!r} is not a "
                        "URL, an object with a URL id, or a recognizedIn object"
                    )
    return problems


def flatten(items: list) -> list:
    """acceptedIssuers: "an array of items, or lists that contain items"."""
    flat = []
    for item in items:
        flat.extend(flatten(item) if isinstance(item, list) else [item])
    return flat


def accepted_issuer(item) -> bool:
    """One of the three acceptedIssuers item forms."""
    if is_url(item):
        return True
    if not isinstance(item, dict):
        return False
    if "recognizedIn" in item:
        recognized = item["recognizedIn"]
        return (
            isinstance(recognized, dict)
            and recognized.get("type") == RECOGNIZED_ENTITY_CREDENTIAL
            and is_url(recognized.get("id"))
        )
    return is_url(item.get("id"))


def did_authentication_problems(query: dict) -> list[str]:
    """3.4.3.1 The DID Authentication Query Format."""
    problems = []
    # acceptedMethods: "Each object in the array MUST contain a property
    # called method with a value that is a DID Method name"
    if "acceptedMethods" in query:
        methods = query["acceptedMethods"]
        if not isinstance(methods, list):
            problems.append("acceptedMethods is not an array")
        elif not all(
            isinstance(item, dict) and isinstance(item.get("method"), str)
            for item in methods
        ):
            problems.append("an acceptedMethods item has no string method")
    # acceptedCryptosuites: "Each object in the array MUST contain a property
    # called cryptosuite with a value that is a Data Integrity cryptosuite
    # name"
    if "acceptedCryptosuites" in query:
        suites = query["acceptedCryptosuites"]
        if not isinstance(suites, list):
            problems.append("acceptedCryptosuites is not an array")
        elif not all(
            isinstance(item, dict) and isinstance(item.get("cryptosuite"), str)
            for item in suites
        ):
            problems.append("an acceptedCryptosuites item has no string cryptosuite")
    return problems


def accepted_encryption_problems(value) -> list[str]:
    """3.4.1 acceptedEncryption: "The value MUST be a map"."""
    if not isinstance(value, dict):
        return ["acceptedEncryption is not a map"]
    problems = []
    # "required: A REQUIRED boolean."
    if not isinstance(value.get("required"), bool):
        problems.append("acceptedEncryption.required is not a boolean")
    # "jwks: A REQUIRED array of one or more public JSON Web Keys [RFC7517]
    # ... Private key material MUST NOT be included."
    jwks = value.get("jwks")
    if not isinstance(jwks, list) or not jwks:
        problems.append("acceptedEncryption.jwks is not an array of one or more JWKs")
    else:
        for jwk in jwks:
            if not isinstance(jwk, dict) or not isinstance(jwk.get("kty"), str):
                problems.append("an acceptedEncryption.jwks item is not a JWK")
            elif PRIVATE_JWK_MEMBERS & set(jwk):
                problems.append("an acceptedEncryption.jwks item has private key members")
    return problems


# Responses


def proofs_of(document: dict) -> list:
    """The proofs of a document, as a list."""
    proof = document.get("proof")
    return [] if proof is None else as_list(proof)


def response_problems(request: dict, presentation) -> list[str]:
    """Problems with a presentation sent in answer to ``request``.

    Signatures, challenge and domain are checked by verification; this
    checks what the request's queries ask for.
    """
    if not isinstance(presentation, dict):
        return ["the verifiable presentation is not an object"]
    problems = []
    for query in as_list(request.get("query", [])):
        if not isinstance(query, dict):
            continue
        if query.get("type") == DID_AUTHENTICATION:
            problems.extend(did_authentication_response_problems(query, presentation))
        elif query.get("type") == QUERY_BY_EXAMPLE:
            problems.extend(query_by_example_response_problems(query, presentation))
    return problems


def did_authentication_response_problems(query: dict, presentation: dict) -> list[str]:
    """3.4.3.2 The DID Authentication Response Format."""
    problems = []
    # "type: A REQUIRED string value that MUST be set to
    # VerifiablePresentation."
    if "VerifiablePresentation" not in as_list(presentation.get("type", [])):
        problems.append("type is not VerifiablePresentation")
    # "holder: A REQUIRED string value that MUST be set to a specific DID that
    # is of the type that was requested in the DID Authentication query."
    holder = presentation.get("holder")
    holder = holder.get("id") if isinstance(holder, dict) else holder
    match = DID_METHOD.match(holder) if isinstance(holder, str) else None
    if match is None:
        problems.append("holder is not a DID")
    elif "acceptedMethods" in query:
        methods = {item["method"] for item in query["acceptedMethods"]}
        if match.group(1) not in methods:
            problems.append(
                f"holder is a did:{match.group(1)} DID; the query accepts "
                + ", ".join(f"did:{m}" for m in sorted(methods))
            )
    # "proof: A REQUIRED value that MUST be one or more specific digital proof
    # types that were requested in the DID Authentication query."
    proofs = proofs_of(presentation)
    if not proofs:
        problems.append("the presentation has no proof")
    elif "acceptedCryptosuites" in query:
        accepted = {item["cryptosuite"] for item in query["acceptedCryptosuites"]}
        for proof in proofs:
            name = proof.get("cryptosuite") or proof.get("type")
            if name not in accepted:
                problems.append(
                    f"proof {name!r} is not an accepted cryptosuite "
                    f"({', '.join(sorted(accepted))})"
                )
    return problems


def query_by_example_response_problems(query: dict, presentation: dict) -> list[str]:
    """A QueryByExample is answered when a presented credential matches it."""
    credential_query = query["credentialQuery"]
    credentials = [c for c in as_list(presentation.get("verifiableCredential", [])) if c]
    if not any(matches_example(credential_query, c) for c in credentials):
        return [
            "no presented credential matches the QueryByExample"
            + (f" ({credential_query['reason']})" if "reason" in credential_query else "")
        ]
    return []


def matches_example(credential_query: dict, credential) -> bool:
    """Whether a credential has the example's types and an accepted issuer."""
    if not isinstance(credential, dict):
        return False
    example = credential_query.get("example") or {}
    wanted = set(as_list(example.get("type", [])))
    if not wanted <= set(as_list(credential.get("type", []))):
        return False
    contexts = as_list(credential.get("@context", []))
    if not all(c in contexts for c in as_list(example.get("@context", []))):
        return False
    issuers = flatten(credential_query.get("acceptedIssuers") or [])
    if issuers:
        issuer = credential.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        # recognizedIn items need the recognized entity list; only URL and id
        # items are matched here
        ids = {i if isinstance(i, str) else i.get("id") for i in issuers}
        if issuer not in ids:
            return False
    return subject_matches(example.get("credentialSubject"), credential)


def subject_matches(example_subject, credential: dict) -> bool:
    """Every example credentialSubject field is in a subject of the credential.

    3.4.2: "To request a field without any statement about an expected
    value, a requester can include the field in the request and leave the
    value as an empty string."
    """
    if not isinstance(example_subject, dict):
        return True
    for subject in as_list(credential.get("credentialSubject", [])):
        if isinstance(subject, dict) and all(
            name in subject and value_matches(value, subject[name])
            for name, value in example_subject.items()
        ):
            return True
    return False


def value_matches(wanted, value) -> bool:
    """An example value: "" for any value, else equal or one of a set."""
    if wanted == "":
        return True
    if value == wanted:
        return True
    return isinstance(value, list) and not isinstance(wanted, list) and wanted in value
