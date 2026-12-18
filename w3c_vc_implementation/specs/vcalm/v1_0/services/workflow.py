"""The workflow service.

Spec: VCALM v1.0, 3.6 Workflows and Exchanges
https://www.w3.org/TR/vcalm/#workflows-and-exchanges

The workflow service's endpoints. Exchanges, and how their steps run, are in
``workflows.exchanges``.
"""

import copy
import functools
import uuid

from aiohttp import web

from ....vc_data_model.v2_0.validation import is_url
from .. import http, instances
from ..http import BadRequest, handler, json_response
from ..workflows.config import workflow_problems
from ..workflows.exchanges import (
    DEFAULT_LIFETIME,
    WORKFLOWS,
    current_step,
    exchange_protocols,
    exchange_state,
    exchange_url,
    expired,
    load_exchange,
    load_workflow,
    lock_for,
    now,
    parse_timestamp,
    save_exchange,
    served_request,
    take_message,
    timestamp,
    workflow_url,
)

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


def needs_service(function):
    """Answer 404 while the wallet has no workflow service instance."""

    @functools.wraps(function)
    async def run(request: web.Request) -> web.Response:
        if await instances.find(http.store(request), "workflows") is None:
            raise BadRequest(
                "no workflow service instance", status=404, title="Not Found"
            )
        return await function(request)

    return run


# 3.6.1 Create Workflow, 3.6.2 Get Workflow Configuration


@handler
@needs_service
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
@needs_service
async def get_workflow(request: web.Request) -> web.Response:
    """Get a workflow's configuration.

    GET /workflows/{localWorkflowId}
    Spec: 3.6.2 Get Workflow Configuration
    https://www.w3.org/TR/vcalm/#get-workflow-configuration
    """
    return json_response(await load_workflow(request))


# 3.6.3 Create Exchange, 3.6.7 Get Exchange State


@handler
@needs_service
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


@handler
@needs_service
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


@handler
@needs_service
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
@needs_service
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


# 3.6.6 Participate in an Exchange


@handler
@needs_service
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


# 3.7.5 inviteRequest Interaction Protocol


@handler
@needs_service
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
