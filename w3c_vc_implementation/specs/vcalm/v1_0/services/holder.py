"""The holder service: presentations.

Spec: VCALM v1.0, 3.5 Presenting
https://www.w3.org/TR/vcalm/#presenting

Holder instances are mounted at ``/holders/{holderId}``. Each has its own
Ed25519 key, kept in Askar, and presents as the did:key DID of that key.
Created presentations are stored, for Get Presentations and Get a Specific
Presentation.
"""

import copy
import uuid

from aiohttp import web

from .....common.problems import ProblemError
from ....vc_data_integrity.v1_0.algorithms import CRYPTOSUITES, add_proof
from ....vc_data_model.v2_0.validation import presentation_problems
from ....vc_di_eddsa.v1_0.algorithms import Ed25519Signer, did_key
from .. import http, instances
from ..http import BadRequest, handler, json_response

PRESENTATIONS = "presentation"
DATA_INTEGRITY_PROOF = "DataIntegrityProof"
DEFAULT_CRYPTOSUITE = "eddsa-rdfc-2022"
# CreatePresentationRequest options (OpenAPI)
CREATE_OPTIONS = {
    "type",
    "cryptosuite",
    "verificationMethod",
    "proofPurpose",
    "created",
    "challenge",
    "domain",
}


async def instance_of(request: web.Request) -> str:
    """The holder instance id named in the path; 404 if there is none."""
    holder_id = request.match_info["holderId"]
    if await instances.find(http.store(request), "holder", holder_id) is None:
        raise BadRequest("no such holder instance", status=404, title="Not Found")
    return holder_id


async def signer_for(request: web.Request, holder_id: str):
    """The holder's DID and a signer for its verification method."""
    key = await http.store(request).ed25519_key(f"holder:{holder_id}")
    did, verification_method = did_key(key)
    return did, Ed25519Signer(key, verification_method)


def proof_options(options: dict, verification_method: str) -> dict:
    """The proof options of a Create Presentation request, with defaults."""
    for name, value in options.items():
        if not isinstance(value, str):
            raise BadRequest(f"options.{name} is not a string")
    # type: "The type of the proof. Default 'DataIntegrityProof'."
    if options.get("type", DATA_INTEGRITY_PROOF) != DATA_INTEGRITY_PROOF:
        raise BadRequest(f"options.type: only {DATA_INTEGRITY_PROOF} is supported")
    cryptosuite = options.get("cryptosuite", DEFAULT_CRYPTOSUITE)
    if cryptosuite not in CRYPTOSUITES:
        raise BadRequest(f"options.cryptosuite {cryptosuite!r} is not supported")
    # verificationMethod: "If omitted, a default verification method will be
    # used."
    if options.get("verificationMethod", verification_method) != verification_method:
        raise BadRequest("options.verificationMethod is not this holder's")
    built = {
        "type": DATA_INTEGRITY_PROOF,
        "cryptosuite": cryptosuite,
        "verificationMethod": verification_method,
        # proofPurpose: "The purpose of the proof. Default 'assertionMethod'."
        "proofPurpose": options.get("proofPurpose", "assertionMethod"),
    }
    for name in ("created", "challenge", "domain"):
        if name in options:
            built[name] = options[name]
    return built


@handler
async def create_presentation(request: web.Request) -> web.Response:
    """Create a presentation.

    POST /holders/{holderId}/presentations
    Spec: 3.5.2 Create Presentation
    https://www.w3.org/TR/vcalm/#create-presentation
    """
    holder_id = await instance_of(request)
    body = await http.read_json(request)
    http.only_keys(body, {"presentation", "options"}, "the request body")
    presentation = body.get("presentation")
    if not isinstance(presentation, dict):
        raise BadRequest("the request body has no presentation")
    options = http.options_of(body, CREATE_OPTIONS)
    did, signer = await signer_for(request, holder_id)
    presentation = copy.deepcopy(presentation)
    holder = presentation.setdefault("holder", did)
    if (holder.get("id") if isinstance(holder, dict) else holder) != did:
        raise BadRequest(f"presentation.holder is not this holder, {did}")
    if "proof" in presentation:
        raise BadRequest("the presentation already has a proof")
    problems = presentation_problems(presentation)
    if problems:
        raise BadRequest(
            "the presentation is not a conforming document: "
            + "; ".join(p["detail"] for p in problems)
        )
    try:
        secured = await add_proof(
            presentation,
            CRYPTOSUITES[options.get("cryptosuite", DEFAULT_CRYPTOSUITE)],
            proof_options(options, signer.verification_method),
            signer,
        )
    except ProblemError as error:
        raise BadRequest(f"{error.name}: {error.detail}") from error
    reference = secured.get("id") or f"urn:uuid:{uuid.uuid4()}"
    await http.store(request).put(
        PRESENTATIONS,
        reference,
        {"id": reference, "verifiablePresentation": secured, "holder": holder_id},
        {"holder": holder_id},
    )
    response = json_response({"verifiablePresentation": secured}, 201)
    return response


@handler
async def get_presentations(request: web.Request) -> web.Response:
    """Get presentations.

    GET /holders/{holderId}/presentations
    Spec: 3.5.3 Get Presentations
    https://www.w3.org/TR/vcalm/#get-presentations
    """
    holder_id = await instance_of(request)
    records = await http.store(request).find(PRESENTATIONS, {"holder": holder_id})
    # "Each item in the array MUST be an object" (a presentation)
    return json_response([record["verifiablePresentation"] for record in records])


async def find_presentation(request: web.Request) -> dict:
    """The stored presentation named in the path; 404 if there is none."""
    holder_id = await instance_of(request)
    record = await http.store(request).get(PRESENTATIONS, request.match_info["id"])
    if record is None or record.get("holder") != holder_id:
        raise BadRequest("presentation not found", status=404, title="Not Found")
    return record


@handler
async def get_presentation(request: web.Request) -> web.Response:
    """Get a specific presentation.

    GET /holders/{holderId}/presentations/{id}
    Spec: 3.5.4 Get a Specific Presentation
    https://www.w3.org/TR/vcalm/#get-a-specific-presentation
    """
    record = await find_presentation(request)
    return json_response(record["verifiablePresentation"])


@handler
async def delete_presentation(request: web.Request) -> web.Response:
    """Delete a specific presentation.

    DELETE /holders/{holderId}/presentations/{id}
    Spec: 3.5.5 Delete a Specific Presentation
    https://www.w3.org/TR/vcalm/#delete-a-specific-presentation
    """
    record = await find_presentation(request)
    await http.store(request).delete(PRESENTATIONS, record["id"])
    # "202 Presentation deleted - this is a 202 by default"
    return web.Response(status=202)


@handler
async def derive_credential(request: web.Request) -> web.Response:
    """Derive a credential.

    POST /holders/{holderId}/credentials/derive
    Spec: 3.5.1 Derive Credential
    https://www.w3.org/TR/vcalm/#derive-credential

    Deriving needs a selective disclosure cryptosuite; this service has none
    (eddsa-rdfc-2022 and eddsa-jcs-2022 only), so every request is refused.
    """
    await instance_of(request)
    body = await http.read_json(request)
    http.only_keys(body, {"verifiableCredential", "options"}, "the request body")
    http.options_of(body, {"selectivePointers"})
    raise BadRequest("this holder has no selective disclosure cryptosuite to derive with")
