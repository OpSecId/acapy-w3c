"""Exchanges: records, locking, expiry, and running a workflow's steps.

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

Credentials are issued by the issuer instance the workflow service instance
names (its ``issuer``); a credential template that leaves out the issuer
gets that instance's DID.
"""

import asyncio
import copy
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from aiohttp import web
from jsonschema import Draft202012Validator

from .....common.problems import ProblemError
from ....vc_data_model.v2_0 import verification
from ....vc_data_model.v2_0.validation import as_list
from .. import http, instances
from ..http import BadRequest
from ..instances import signer_for
from ..services import issuer
from . import callbacks, encryption, templates
from .config import find_template, step_problems
from .presentation_request import request_problems, response_problems
from .templates import TemplateError

WORKFLOWS = "workflow"
EXCHANGES = "exchange"
VC_V2 = "https://www.w3.org/ns/credentials/v2"
DEFAULT_LIFETIME = timedelta(minutes=15)
# Exchange record fields returned by Get Exchange State (GetExchangeResponse)
STATE_FIELDS = ("id", "sequence", "expires", "step", "state", "lastError", "variables")

# One lock per exchange: messages to an exchange are handled one at a time
_LOCKS: dict[str, asyncio.Lock] = {}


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


def exchange_state(exchange: dict) -> dict:
    """The exchange as Get Exchange State returns it (no keys, no internals)."""
    return {name: exchange[name] for name in STATE_FIELDS if name in exchange}


def exchange_protocols(url: str) -> dict:
    """The protocols of an exchange: this API (3.7.6) and inviteRequest (3.7.5)."""
    return {"vcapi": url, "inviteRequest": f"{url}/invite-request/response"}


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
        callbacks.notify(request, step, exchange)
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
    instance = await workflow_issuer(request)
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


async def workflow_issuer(request: web.Request):
    """The issuer instance workflows issue with (the workflow service's)."""
    store = http.store(request)
    service = await instances.find(store, "workflows")
    instance = await instances.issuer(store, service["issuer"]) if service else None
    if instance is None:
        raise BadRequest(
            "the workflow service has no issuer instance",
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
    from ..services.verifier import status_checker

    return status_checker(request)
