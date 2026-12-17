"""The workflow service: workflows and exchanges.

Spec: VCALM v1.0, 3.6 Workflows and Exchanges
https://www.w3.org/TR/vcalm/#workflows-and-exchanges

A workflow is a set of named steps; an exchange runs one workflow for one
exchange client. The exchange client takes part with the messages of 3.6.6
(POST ``{}`` to start or to learn what the current step expects, then a
verifiable presentation in answer to a request). A step may:

- ask for a presentation (``verifiablePresentationRequest``, with
  ``createChallenge`` for a challenge made by the service and the extension
  ``acceptedEncryption: {"required": <boolean>}`` for an encrypted answer);
- check what it receives (``presentationSchema``,
  ``verifyPresentationResponseSchema``);
- issue credentials from the workflow's credential templates
  (``issueRequests``), offer a presentation (``verifiablePresentation``) and
  send the client on (``redirectUrl``);
- notify a URL once it has run (``callback``), without waiting on it;
- name the step after it (``nextStep``).

A step reached after a completed step runs at once when it asks for
nothing, so a step that only issues delivers its credentials in the response
to the presentation that unlocked it.

Credentials are issued by the issuer instance named in the configuration
(``workflow_issuer``); a credential template that leaves out the issuer gets
that instance's DID.
"""

import asyncio
import copy
import logging
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import aiohttp
from aiohttp import web
from jsonschema import Draft202012Validator

from .....common.problems import ProblemError
from ....vc_data_model.v2_0 import verification
from ....vc_data_model.v2_0.validation import as_list, is_url
from .. import http
from ..http import BadRequest, handler, json_response
from ..instances import issuer_instances, signer_for
from ..workflows import encryption, templates
from ..workflows.config import find_template, step_problems, workflow_problems
from ..workflows.presentation_request import request_problems, response_problems
from ..workflows.templates import TemplateError
from . import issuer

LOGGER = logging.getLogger(__name__)

WORKFLOWS = "workflow"
EXCHANGES = "exchange"
VC_V2 = "https://www.w3.org/ns/credentials/v2"
DEFAULT_LIFETIME = timedelta(minutes=15)
CALLBACK_TIMEOUT = aiohttp.ClientTimeout(total=10)
# ExchangeParticipationClientMessage properties
CLIENT_MESSAGE_KEYS = {
    "verifiablePresentation",
    "verifiablePresentationRequest",
    "exchangeVerifiablePresentation",
    "redirectUrl",
    "referenceId",
}
# InviteResponse properties (3.7.5)
INVITE_RESPONSE_KEYS = {"url", "purpose", "referenceId"}
# Exchange record fields returned by Get Exchange State (GetExchangeResponse)
STATE_FIELDS = ("id", "sequence", "expires", "step", "state", "lastError", "variables")

# One lock per exchange: messages to an exchange are handled one at a time
_LOCKS: dict[str, asyncio.Lock] = {}
# Callbacks in flight, kept so they are not collected before they finish
_CALLBACKS: set = set()


# URLs and records


def workflows_url(request: web.Request) -> str:
    """The public URL of the workflows collection."""
    return f"{http.config(request).public_url}/workflows"


def workflow_url(request: web.Request, workflow_id: str) -> str:
    """The public URL of a workflow."""
    return f"{workflows_url(request)}/{quote(workflow_id, safe='')}"


def exchange_url(request: web.Request, workflow_id: str, exchange_id: str) -> str:
    """The public URL of an exchange."""
    return f"{workflow_url(request, workflow_id)}/exchanges/{quote(exchange_id, safe='')}"


def exchange_key(workflow_id: str, exchange_id: str) -> str:
    """The record name of an exchange."""
    return f"{workflow_id}/{exchange_id}"


def not_found(what: str) -> BadRequest:
    """A 404 problem."""
    return BadRequest(f"{what} not found", status=404, title="Not Found")


async def load_workflow(request: web.Request) -> dict:
    """The workflow named in the path; 404 if there is none."""
    workflow = await http.store(request).get(
        WORKFLOWS, request.match_info["localWorkflowId"]
    )
    if workflow is None:
        raise not_found("workflow")
    return workflow


async def load_exchange(request: web.Request) -> tuple[dict, dict]:
    """The workflow and exchange named in the path; 404 if either is missing."""
    workflow = await load_workflow(request)
    exchange = await http.store(request).get(
        EXCHANGES,
        exchange_key(workflow["id"], request.match_info["localExchangeId"]),
    )
    if exchange is None:
        raise not_found("exchange")
    return workflow, exchange


async def save_exchange(request: web.Request, exchange: dict) -> None:
    """Store an exchange record."""
    await http.store(request).put(
        EXCHANGES,
        exchange_key(exchange["workflowId"], exchange["id"]),
        exchange,
        {"workflowId": exchange["workflowId"]},
    )


def lock_for(workflow_id: str, exchange_id: str) -> asyncio.Lock:
    """The lock of an exchange."""
    return _LOCKS.setdefault(exchange_key(workflow_id, exchange_id), asyncio.Lock())


def now() -> datetime:
    """The current time in UTC."""
    return datetime.now(timezone.utc)


def timestamp(moment: datetime) -> str:
    """An XML Schema dateTimeStamp in UTC, to the second."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(value) -> datetime | None:
    """A dateTimeStamp (a time with a timezone), or None."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def expired(exchange: dict) -> bool:
    """Whether the exchange is past its expires time."""
    return parse_timestamp(exchange["expires"]) <= now()


# 3.6.1 Create Workflow, 3.6.2 Get Workflow Configuration


@handler
async def create_workflow(request: web.Request) -> web.Response:
    """Create a workflow.

    POST /workflows
    Spec: 3.6.1 Create Workflow
    https://www.w3.org/TR/vcalm/#create-workflow
    """
    body = await http.read_json(request)
    problems = workflow_problems(body)
    if problems:
        raise BadRequest("the workflow is not valid: " + "; ".join(problems))
    # id: "The ID that will be used for the created workflow. Passing an ID
    # is OPTIONAL."
    workflow_id = body.get("id") or f"urn:uuid:{uuid.uuid4()}"
    workflow = {**body, "id": workflow_id}
    if not await http.store(request).insert(WORKFLOWS, workflow_id, workflow):
        raise BadRequest(f"a workflow with id {workflow_id!r} already exists")
    # "Creates a new workflow and returns location of workflow metadata in a
    # response header."
    response = json_response({"id": workflow_id}, 201)
    response.headers["Location"] = workflow_url(request, workflow_id)
    return response


@handler
async def get_workflow(request: web.Request) -> web.Response:
    """Get a workflow's configuration.

    GET /workflows/{localWorkflowId}
    Spec: 3.6.2 Get Workflow Configuration
    https://www.w3.org/TR/vcalm/#get-workflow-configuration
    """
    return json_response(await load_workflow(request))


# 3.6.3 Create Exchange, 3.6.7 Get Exchange State


@handler
async def create_exchange(request: web.Request) -> web.Response:
    """Create an exchange.

    POST /workflows/{localWorkflowId}/exchanges
    Spec: 3.6.3 Create Exchange
    https://www.w3.org/TR/vcalm/#create-exchange
    """
    workflow = await load_workflow(request)
    body = await http.read_json(request, allow_empty=True)
    http.only_keys(body, {"expires", "variables", "openId"}, "the request body")
    if "openId" in body:
        raise BadRequest("openId: this service does not support OID4VCI or OID4VP")
    variables = body.get("variables", {})
    if not isinstance(variables, dict):
        raise BadRequest("variables is not an object")
    if "expires" in body:
        # expires: "The date and time (expressed as an XML Schema
        # dateTimeStamp) that the exchange expires."
        moment = parse_timestamp(body["expires"])
        if moment is None:
            raise BadRequest("expires is not an XML Schema dateTimeStamp")
        if moment <= now():
            raise BadRequest("expires is not in the future")
        expires = body["expires"]
    else:
        expires = timestamp(now() + DEFAULT_LIFETIME)
    exchange_id = str(uuid.uuid4())
    exchange = {
        # id: "The local exchange ID that identifies the exchange."
        "id": exchange_id,
        # sequence: "Set to 0 on creation."
        "sequence": 0,
        "expires": expires,
        "step": workflow["initialStep"],
        # state: 'set to "pending" on creation'
        "state": "pending",
        "variables": copy.deepcopy(variables),
        "workflowId": workflow["id"],
        "challenges": {},
    }
    await save_exchange(request, exchange)
    response = json_response({"id": exchange_id}, 201)
    response.headers["Location"] = exchange_url(request, workflow["id"], exchange_id)
    return response


def exchange_state(exchange: dict) -> dict:
    """The exchange as Get Exchange State returns it (no keys, no internals)."""
    return {name: exchange[name] for name in STATE_FIELDS if name in exchange}


@handler
async def get_exchange_state(request: web.Request) -> web.Response:
    """Get an exchange's state.

    GET /workflows/{localWorkflowId}/exchanges/{localExchangeId}
    Spec: 3.6.7 Get Exchange State
    https://www.w3.org/TR/vcalm/#get-exchange-state
    """
    _, exchange = await load_exchange(request)
    if exchange["state"] in ("pending", "active") and expired(exchange):
        exchange["state"] = "invalid"
    return json_response(exchange_state(exchange))


# 3.6.4 Get Exchange Protocols, 3.6.5 Get Current Exchange VPR


def exchange_protocols(url: str) -> dict:
    """The protocols of an exchange: this API (3.7.6) and inviteRequest (3.7.5)."""
    return {"vcapi": url, "inviteRequest": f"{url}/invite-request/response"}


@handler
async def get_exchange_protocols(request: web.Request) -> web.Response:
    """Get the protocols an exchange supports.

    GET /workflows/{localWorkflowId}/exchanges/{localExchangeId}/protocols
    Spec: 3.6.4 Get Exchange Protocols
    https://www.w3.org/TR/vcalm/#get-exchange-protocols
    """
    workflow, exchange = await load_exchange(request)
    url = exchange_url(request, workflow["id"], exchange["id"])
    return json_response({"protocols": exchange_protocols(url)})


@handler
async def get_current_request(request: web.Request) -> web.Response:
    """Get the exchange's current verifiable presentation request.

    GET /workflows/{localWorkflowId}/exchanges/{localExchangeId}/request
    Spec: 3.6.5 Get Current Exchange VPR
    https://www.w3.org/TR/vcalm/#get-current-exchange-vpr
    """
    workflow, exchange = await load_exchange(request)
    async with lock_for(workflow["id"], exchange["id"]):
        workflow, exchange = await load_exchange(request)
        vpr = None
        if exchange["state"] in ("pending", "active") and not expired(exchange):
            step = current_step(workflow, exchange)
            vpr = served_request(step, exchange)
            # the challenge and key made for the request are kept
            await save_exchange(request, exchange)
    return json_response({"verifiablePresentationRequest": vpr or {}})


# Steps


def current_step(workflow: dict, exchange: dict) -> dict:
    """The current step's data, with a step template evaluated.

    stepTemplate: a template evaluated with the exchange's variables; the
    step data it gives is checked as StepData.
    """
    step = workflow["steps"][exchange["step"]]
    if "stepTemplate" not in step:
        return step
    try:
        evaluated = templates.evaluate(step["stepTemplate"], exchange["variables"])
    except TemplateError as error:
        raise BadRequest(f"step {exchange['step']}: {error}") from error
    problems = step_problems(evaluated, workflow)
    if not problems and "stepTemplate" in evaluated:
        problems = ["the step template gives another step template"]
    if problems:
        raise BadRequest(
            f"step {exchange['step']} from its template: " + "; ".join(problems)
        )
    return evaluated


def served_request(step: dict, exchange: dict) -> dict | None:
    """The request the step sends, with its challenge and encryption keys.

    createChallenge: "tells the exchange to handle challenge management";
    the challenge is made once per step and kept in the exchange.
    acceptedEncryption (3.4.1): the exchange's public key, never the private
    one ("Private key material MUST NOT be included").
    """
    if "verifiablePresentationRequest" not in step:
        return None
    vpr = copy.deepcopy(step["verifiablePresentationRequest"])
    if step.get("createChallenge"):
        challenges = exchange.setdefault("challenges", {})
        if exchange["step"] not in challenges:
            challenges[exchange["step"]] = f"urn:uuid:{uuid.uuid4()}"
        vpr["challenge"] = challenges[exchange["step"]]
    if "acceptedEncryption" in step:
        if not exchange.get("encryptionKey"):
            exchange["encryptionKey"] = encryption.new_key()
        vpr["acceptedEncryption"] = {
            "required": step["acceptedEncryption"]["required"],
            "jwks": [encryption.public_jwk(exchange["encryptionKey"])],
        }
    return vpr


# 3.6.6 Participate in an Exchange


@handler
async def participate(request: web.Request) -> web.Response:
    """Participate in an exchange.

    POST /workflows/{localWorkflowId}/exchanges/{localExchangeId}
    Spec: 3.6.6 Participate in an Exchange
    https://www.w3.org/TR/vcalm/#participate-in-an-exchange
    """
    body = await http.read_json(request, allow_empty=True)
    # "Custom properties and values might also be included, but are expected
    # to trigger errors in implementations that do not recognize them."
    http.only_keys(body, CLIENT_MESSAGE_KEYS, "the message")
    if "referenceId" in body and not isinstance(body["referenceId"], str):
        raise BadRequest("referenceId is not a string")
    workflow, exchange = await load_exchange(request)
    async with lock_for(workflow["id"], exchange["id"]):
        workflow, exchange = await load_exchange(request)
        if exchange["state"] in ("complete", "invalid"):
            raise BadRequest(f"the exchange is {exchange['state']}")
        if expired(exchange):
            exchange["state"] = "invalid"
            await save_exchange(request, exchange)
            raise BadRequest("the exchange has expired")
        try:
            message = await take_message(request, workflow, exchange, body)
        except BadRequest as error:
            # lastError: the problem with the message the exchange refused
            exchange["lastError"] = error.problem()
            await save_exchange(request, exchange)
            raise
        await save_exchange(request, exchange)
    return json_response(message)


async def take_message(request, workflow: dict, exchange: dict, body: dict) -> dict:
    """Act on a client message; the message the service sends back."""
    if exchange["state"] == "pending":
        exchange["state"] = "active"
    step = current_step(workflow, exchange)
    vpr = served_request(step, exchange)
    if "exchangeVerifiablePresentation" in body or "redirectUrl" in body:
        raise BadRequest(
            "this exchange accepts verifiablePresentation and "
            "verifiablePresentationRequest messages only"
        )
    if "verifiablePresentation" in body:
        if vpr is None:
            raise BadRequest("the current step does not request a presentation")
        presentation = await receive_presentation(
            request, step, vpr, exchange, body["verifiablePresentation"]
        )
        results = exchange["variables"].setdefault("results", {})
        results[exchange["step"]] = {"verifiablePresentation": presentation}
        return await complete_step(request, workflow, exchange, step)
    if "verifiablePresentationRequest" in body:
        # "Posting a Verifiable Presentation Request will result in either a
        # 4xx error or ... one or more Verifiable Presentations"
        problems = request_problems(body["verifiablePresentationRequest"])
        if problems:
            raise BadRequest("the request is not valid: " + "; ".join(problems))
        if vpr is not None or "verifiablePresentation" not in step:
            raise BadRequest("the current step has no presentation to offer")
        return await complete_step(request, workflow, exchange, step)
    # "Posting an empty body will start the exchange or return what the
    # exchange is expecting to complete the next step."
    if vpr is not None:
        return {"verifiablePresentationRequest": vpr}
    return await complete_step(request, workflow, exchange, step)


async def complete_step(request, workflow: dict, exchange: dict, step: dict) -> dict:
    """Run the step's outputs and move on: the message for the client.

    nextStep: "The name of the next step in the sequence." A next step that
    asks for a presentation ends the message with its request; one that asks
    for nothing runs too. Without a next step the exchange is complete.
    """
    message: dict = {}
    for _ in range(len(workflow["steps"])):
        await run_outputs(request, workflow, exchange, step, message)
        notify(request, step, exchange)
        exchange["sequence"] += 1
        if "nextStep" not in step:
            exchange["state"] = "complete"
            return message
        exchange["step"] = step["nextStep"]
        step = current_step(workflow, exchange)
        vpr = served_request(step, exchange)
        if vpr is not None:
            message["verifiablePresentationRequest"] = vpr
            return message
    raise BadRequest("the workflow's steps repeat without asking for anything")


async def run_outputs(request, workflow, exchange: dict, step: dict, message: dict):
    """Issue the step's credentials and add what the step sends to the message."""
    credentials = []
    for issue_request in step.get("issueRequests", []):
        credential = await issue_from_template(request, workflow, exchange, issue_request)
        credentials.append(credential)
        # result: "identifies where the result of the issue request is to be
        # stored"
        if "result" in issue_request:
            templates.store(exchange["variables"], issue_request["result"], credential)
    presentation = copy.deepcopy(step.get("verifiablePresentation"))
    if credentials:
        presentation = presentation or {
            "@context": [VC_V2],
            "type": ["VerifiablePresentation"],
        }
        presentation["verifiableCredential"] = (
            as_list(presentation.get("verifiableCredential", [])) + credentials
        )
    if presentation:
        message["verifiablePresentation"] = presentation
    if "redirectUrl" in step:
        message["redirectUrl"] = step["redirectUrl"]


async def issue_from_template(request, workflow, exchange: dict, issue_request) -> dict:
    """Issue the credential a credential template gives.

    The template is evaluated with the exchange's variables; an issue
    request's ``variables`` (an object, or the name of or a JSON pointer to
    a variable holding one) are added at the top level. The template gives
    ``{"credential": ..., "options": ...}`` (credentialTemplates in the
    OpenAPI) or the credential itself.
    """
    template = find_template(workflow, issue_request)
    variables = copy.deepcopy(exchange["variables"])
    extra = issue_request.get("variables")
    if isinstance(extra, str):
        extra = (
            templates.resolve_pointer(variables, extra)
            if extra.startswith("/")
            else variables.get(extra)
        )
    if isinstance(extra, dict):
        variables.update(extra)
    try:
        rendered = templates.evaluate(template, variables)
    except TemplateError as error:
        raise BadRequest(f"a credential template: {error}") from error
    options = {}
    if isinstance(rendered, dict) and isinstance(rendered.get("credential"), dict):
        options = rendered.get("options") or {}
        rendered = rendered["credential"]
    if not isinstance(rendered, dict):
        raise BadRequest("a credential template did not give a credential")
    http.only_keys(options, issuer.ISSUE_OPTIONS, "the template's options", option=True)
    instance = workflow_issuer(request)
    did, _ = await signer_for(http.store(request), instance)
    credential = copy.deepcopy(rendered)
    if credential.get("issuer") is None:
        credential["issuer"] = did
    elif isinstance(credential["issuer"], dict) and "id" not in credential["issuer"]:
        credential["issuer"]["id"] = did
    try:
        return await issuer.issue(request, credential, options, instance=instance)
    except ProblemError as error:
        raise BadRequest(f"{error.name}: {error.detail}") from error


def workflow_issuer(request: web.Request):
    """The issuer instance workflows issue with."""
    config = http.config(request)
    instances = issuer_instances(config.issuers)
    instance = instances.get(config.workflow_issuer)
    if instance is None:
        raise BadRequest(
            f"the workflow issuer instance {config.workflow_issuer!r} is not configured",
            status=500,
            title="Internal Server Error",
        )
    return instance


async def receive_presentation(request, step, vpr, exchange, presentation) -> dict:
    """Check a presentation sent in answer to the step's request.

    The presentation is decrypted when encrypted (3.4.1 acceptedEncryption),
    verified with the request's challenge and domain, checked against the
    request's queries and the step's presentationSchema. Returns the
    (decrypted) presentation.
    """
    if isinstance(presentation, list):
        if len(presentation) != 1:
            raise BadRequest("send one verifiable presentation for this step")
        presentation = presentation[0]
    presentation = decrypt_if_encrypted(step, exchange, presentation)
    result, credentials = await verification.verify_presentation(
        presentation,
        challenge=vpr.get("challenge"),
        domain=vpr.get("domain"),
        profile=request.app.get(http.PROFILE_KEY),
        check_status=verifier_status_checker(request),
    )
    if not result.status:
        first = (result.errors or [{}])[0]
        raise BadRequest(
            "the presentation did not verify: "
            + "; ".join(e.get("detail", e.get("title", "")) for e in result.errors),
            title=first.get("title", "Bad Request"),
            type=first.get("type", http.ABOUT_BLANK),
        )
    problems = response_problems(vpr, presentation)
    if problems:
        raise BadRequest(
            "the presentation does not answer the request: " + "; ".join(problems)
        )
    check_schema(step.get("presentationSchema"), presentation, "presentationSchema")
    verify_response = {
        "verified": True,
        "problemDetails": result.warnings,
        "results": {
            "presentation": result.results,
            "credentials": [{"verified": c.status} for c in credentials],
        },
    }
    check_schema(
        step.get("verifyPresentationResponseSchema"),
        verify_response,
        "verifyPresentationResponseSchema",
    )
    return presentation


def decrypt_if_encrypted(step: dict, exchange: dict, presentation) -> dict:
    """The presentation, decrypted when it is an encrypted envelope.

    3.4.1 required: "If true, the holder MUST encrypt the response using one
    of the provided keys."
    """
    if encryption.is_encrypted(presentation):
        if not exchange.get("encryptionKey"):
            raise BadRequest("the step did not offer keys to encrypt to")
        try:
            return encryption.decrypt_presentation(
                presentation, exchange["encryptionKey"]
            )
        except encryption.DecryptionError as error:
            raise BadRequest(str(error)) from error
    if (step.get("acceptedEncryption") or {}).get("required"):
        raise BadRequest("the step requires an encrypted presentation")
    return presentation


def check_schema(schema, document: dict, name: str) -> None:
    """Validate a document against a step's JSON Schema, if it has one."""
    if schema is None:
        return
    errors = sorted(
        Draft202012Validator(schema["jsonSchema"]).iter_errors(document),
        key=lambda e: list(e.path),
    )
    if errors:
        raise BadRequest(
            f"{name}: " + "; ".join(e.message for e in errors[:5]),
        )


def verifier_status_checker(request):
    """The verifier's credentialStatus check."""
    from .verifier import status_checker

    return status_checker(request)


# 3.6.8 Exchange Step Callbacks


def notify(request: web.Request, step: dict, exchange: dict) -> None:
    """Send the step's callback without waiting for it.

    3.6.8: "A workflow service is expected to make callbacks in a way that
    does not block the exchange".
    """
    url = (step.get("callback") or {}).get("url")
    if not url:
        return
    data = {
        "event": {
            "data": {
                # exchangeId: "A URL to the exchange state"
                "exchangeId": exchange_url(
                    request, exchange["workflowId"], exchange["id"]
                )
            }
        }
    }
    task = asyncio.get_running_loop().create_task(send_callback(url, data))
    _CALLBACKS.add(task)
    task.add_done_callback(_CALLBACKS.discard)


async def send_callback(url: str, data: dict) -> None:
    """POST callback data; failures are logged, never raised."""
    try:
        async with aiohttp.ClientSession(timeout=CALLBACK_TIMEOUT) as session:
            async with session.post(url, json=data) as response:
                if response.status >= 400:
                    LOGGER.warning("callback %s answered %s", url, response.status)
    except (aiohttp.ClientError, asyncio.TimeoutError) as error:
        LOGGER.warning("callback %s failed: %s", url, error)


# 3.7.5 inviteRequest Interaction Protocol


@handler
async def invite_request_response(request: web.Request) -> web.Response:
    """Receive the response to an invite request.

    POST /workflows/{localWorkflowId}/exchanges/{localExchangeId}/invite-request/response
    Spec: 3.7.5 inviteRequest Interaction Protocol
    https://www.w3.org/TR/vcalm/#inviterequest-interaction-protocol

    The InviteResponse is kept in the exchange as
    ``variables.results.<step>.inviteRequest.inviteResponse`` (ExchangeStepResults).
    """
    body = await http.read_json(request)
    http.only_keys(body, INVITE_RESPONSE_KEYS, "the invite response")
    if not is_url(body.get("url")):
        raise BadRequest("url is not a URL")
    for name in ("purpose", "referenceId"):
        if name in body and not isinstance(body[name], str):
            raise BadRequest(f"{name} is not a string")
    workflow, exchange = await load_exchange(request)
    async with lock_for(workflow["id"], exchange["id"]):
        workflow, exchange = await load_exchange(request)
        if exchange["state"] in ("complete", "invalid") or expired(exchange):
            raise BadRequest("the exchange is no longer open")
        results = exchange["variables"].setdefault("results", {})
        results.setdefault(exchange["step"], {})["inviteRequest"] = {
            "inviteResponse": body
        }
        exchange["state"] = "active"
        exchange["sequence"] += 1
        await save_exchange(request, exchange)
    return json_response({})
