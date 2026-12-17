"""The issuer service.

Spec: VCALM v1.0, 3.2 Issuing
https://www.w3.org/TR/vcalm/#issuing
"""

import copy
from datetime import datetime, timezone

from aiohttp import web

from .....common.problems import ProblemError
from ....vc_bitstring_status_list.v1_0 import algorithms as status_algorithms
from ....vc_data_integrity.v1_0.algorithms import (
    CRYPTOSUITES,
    add_proof,
    add_proof_set_chain,
    inject_context,
    proof_options,
)
from ....vc_data_model import versions
from .. import http
from ..http import BadRequest, handler, json_response
from ..instances import issuer_instances, signer_for

CREDENTIALS = "credential"

# IssueCredentialOptions (oas.yaml): the options this endpoint understands
ISSUE_OPTIONS = {"credentialId", "mandatoryPointers"}


def instance_of(request: web.Request):
    """The issuer instance named in the path; 404 if there is none."""
    instances = issuer_instances(http.config(request).issuers)
    instance = instances.get(request.match_info["issuerId"])
    if instance is None:
        raise BadRequest("no such issuer instance", status=404, title="Not Found")
    return instance


def issuer_id(credential: dict):
    """credential.issuer as a URL (the issuer, or its id)."""
    issuer = credential.get("issuer")
    return issuer.get("id") if isinstance(issuer, dict) else issuer


def created_now() -> str:
    """The current time as a dateTimeStamp in UTC, to the second."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_conforming(instance, credential: dict) -> None:
    """Refuse a credential the instance does not secure: raise BadRequest.

    Only a conforming document is secured (VCDM 2.0 1.3: "A conforming
    issuer implementation ... MUST include all required properties in the
    conforming documents it produces"). A VC Data Model v1.1 credential is
    checked with the v1.1 rules.
    """
    problems = versions.credential_problems(
        {k: v for k, v in credential.items() if k != "proof"}
    )
    if problems:
        raise BadRequest(
            "the credential is not a conforming document: "
            + "; ".join(p["detail"] for p in problems)
        )
    # Bitstring Status List v1.0 extends VC Data Model v2.0: its entries are
    # not added to a v1.1 credential
    if instance.status_purposes and versions.version_of(credential) == "1.1":
        raise BadRequest(
            f"issuer instance {instance.id} adds Bitstring Status List entries, "
            "which need a VC Data Model v2.0 credential"
        )


async def issue(
    request: web.Request, credential: dict, options: dict, *, instance=None
) -> dict:
    """Issue a credential with an issuer instance: the verifiable credential.

    Shared by the endpoint and by workflow steps that issue credentials.
    """
    instance = instance or instance_of(request)
    store = http.store(request)
    did, _ = await signer_for(store, instance)

    if not isinstance(credential, dict):
        raise BadRequest("credential is not an object")
    # 400: "The provided value of 'issuer' does not match the expected
    # configuration."
    if issuer_id(credential) != did:
        raise BadRequest(
            f"credential.issuer {issuer_id(credential)!r} does not match this "
            f"issuer instance, {did}"
        )
    check_conforming(instance, credential)
    credential_id = options.get("credentialId")
    if credential_id is not None and not isinstance(credential_id, str):
        raise BadRequest("options.credentialId is not a string")
    mandatory_pointers = options.get("mandatoryPointers")
    if mandatory_pointers:
        if not selective(instance):
            raise BadRequest(
                "options.mandatoryPointers: this instance issues with "
                f"{', '.join(instance.cryptosuites)}, which have no selective "
                "disclosure"
            )
        if not isinstance(mandatory_pointers, list) or not all(
            isinstance(p, str) for p in mandatory_pointers
        ):
            raise BadRequest("options.mandatoryPointers is not a list of strings")
    reference = credential_id or credential.get("id")
    # Bitstring Status List 3.: a status entry in the credential that breaks
    # a 2.1 MUST raises MALFORMED_VALUE_ERROR
    for entry in status_algorithms.find_entries(credential):
        status_algorithms.raise_malformed(
            status_algorithms.entry_problems(entry), "BitstringStatusListEntry"
        )
    credential = await add_status_entries(request, instance, credential, reference)

    secured = await secure(store, instance, credential, mandatory_pointers)

    # The stored copy is what GET /credentials/{id} returns; issuing again
    # with the same id replaces it
    if reference is not None:
        await store.put(
            CREDENTIALS,
            reference,
            {"id": reference, "verifiableCredential": secured, "issuer": instance.id},
            {"issuer": instance.id},
        )
    return secured


def selective(instance) -> bool:
    """Whether one of the instance's cryptosuites does selective disclosure."""
    return any(
        getattr(CRYPTOSUITES[name], "selective_disclosure", False)
        for name in instance.cryptosuites
    )


async def secure(store, instance, credential: dict, mandatory_pointers=None) -> dict:
    """The credential with one proof per cryptosuite of the instance.

    "If a use case requires an issuer instance to attach multiple proofs to
    the provided credential, the instance MUST attach all of these proofs in
    response to a single call". Existing proofs: Proof Sets (new proofs
    appended, not bound to the existing ones). A selective disclosure
    cryptosuite (ecdsa-sd-2023) makes a base proof, with the
    mandatoryPointers option (VCALM 3.2.1 IssueCredentialOptions).
    """
    _, signer = await signer_for(store, instance)
    secured = copy.deepcopy(credential)
    created = created_now()
    # VC Data Integrity 2.4.2 Context Injection, before any proof is made,
    # so every proof covers the same @context
    for name in instance.cryptosuites:
        secured = inject_context(secured, CRYPTOSUITES[name])
    for name in instance.cryptosuites:
        options = proof_options(
            CRYPTOSUITES[name],
            created=created,
            verificationMethod=signer.verification_method,
            proofPurpose="assertionMethod",
        )
        if getattr(CRYPTOSUITES[name], "selective_disclosure", False):
            options["mandatoryPointers"] = list(mandatory_pointers or [])
        if "proof" in secured:
            secured = await add_proof_set_chain(
                secured, CRYPTOSUITES[name], options, signer
            )
        else:
            secured = await add_proof(secured, CRYPTOSUITES[name], options, signer)
    return secured


async def add_status_entries(request, instance, credential: dict, reference) -> dict:
    """The credential with the instance's status entries added.

    VCALM 2.3: the instance knows "whether or not a status list is
    involved". One BitstringStatusListEntry per configured status purpose,
    after any credentialStatus the credential already has.
    """
    if not instance.status_purposes:
        return credential
    from . import status

    entries = [
        await status.allocate(
            request,
            instance.status_service,
            purpose,
            reference,
            instance.index_allocator,
        )
        for purpose in instance.status_purposes
    ]
    existing = credential.get("credentialStatus")
    combined = ([] if existing is None else as_list(existing)) + entries
    credential = dict(credential)
    credential["credentialStatus"] = combined[0] if len(combined) == 1 else combined
    return credential


def as_list(value) -> list:
    """A value as a list."""
    return value if isinstance(value, list) else [value]


@handler
async def issue_credential(request: web.Request) -> web.Response:
    """Issue a credential.

    POST /issuers/{issuerId}/credentials/issue
    Spec: 3.2.1 Issue Credential
    https://www.w3.org/TR/vcalm/#issue-credential
    """
    instance = instance_of(request)
    body = await http.read_json(request)
    http.only_keys(body, {"credential", "options"}, "the request body")
    if "credential" not in body:
        raise BadRequest("the request body has no credential")
    options = http.options_of(body, ISSUE_OPTIONS)
    try:
        secured = await issue(request, body["credential"], options, instance=instance)
    except ProblemError as error:
        raise BadRequest(f"{error.name}: {error.detail}") from error
    return json_response({"verifiableCredential": secured}, 201)


@handler
async def get_credential(request: web.Request) -> web.Response:
    """Get a specific credential.

    GET /issuers/{issuerId}/credentials/{id}
    Spec: 3.2.2 Get a Specific Credential
    https://www.w3.org/TR/vcalm/#get-a-specific-credential
    """
    instance = instance_of(request)
    record = await http.store(request).get(CREDENTIALS, request.match_info["id"])
    if record is None or record.get("issuer") != instance.id:
        raise BadRequest("credential not found", status=404, title="Not Found")
    return json_response({"verifiableCredential": record["verifiableCredential"]})


@handler
async def delete_credential(request: web.Request) -> web.Response:
    """Delete a specific credential.

    DELETE /issuers/{issuerId}/credentials/{id}
    Spec: 3.2.3 Delete a Specific Credential
    https://www.w3.org/TR/vcalm/#delete-a-specific-credential
    """
    instance = instance_of(request)
    store = http.store(request)
    record = await store.get(CREDENTIALS, request.match_info["id"])
    if record is None or record.get("issuer") != instance.id:
        raise BadRequest("credential not found", status=404, title="Not Found")
    await store.delete(CREDENTIALS, request.match_info["id"])
    # "202 Credential deleted - this is a 202 by default"
    return web.Response(status=202)


@handler
async def describe_issuer(request: web.Request) -> web.Response:
    """The issuer instance's configuration (administration, not in VCALM).

    GET /issuers/{issuerId}
    VCALM 2.3: "Administration endpoints for configuring instances could be
    provided by implementations".
    """
    instance = instance_of(request)
    did, signer = await signer_for(http.store(request), instance)
    return json_response(
        {
            "id": instance.id,
            "issuer": did,
            "verificationMethod": signer.verification_method,
            "cryptosuites": list(instance.cryptosuites),
        }
    )
