"""The page's API: lists from the index, actions on the agent.

The console acts on the agent as a coordinator (VCALM v1.0, 2.2): issuing,
verifying, presenting, workflows, exchanges and status lists go to the
agent's instances named in the settings (``CONSOLE_ISSUER`` and so on), at
their own paths on the agent's public server. Lists come from the index.

Responses of the agent are passed back as they are (status, body,
Content-Type). A ``Location`` the agent gives for a workflow, exchange or
status list is rewritten to the console's page for it.
"""

from urllib.parse import quote

from aiohttp import web

from . import context
from .index import CREDENTIALS, EXCHANGES, IDENTIFIERS, STATUS_LISTS, WORKFLOWS
from .problems import Problem, handler, json_response, read_json


def q(value: str) -> str:
    """A path segment."""
    return quote(value, safe="")


def page_location(request: web.Request, location: str | None) -> str | None:
    """The console's page for an agent URL, if it has one; else the URL."""
    if not location:
        return location
    settings = context.settings(request)
    public = settings.agent_public_url
    if location.startswith(public + "/workflows/"):
        return settings.base_url + location[len(public) :]
    lists = f"{public}/statuses/{q(settings.status)}/status-lists/"
    if location.startswith(lists):
        return f"{settings.base_url}/status-lists/{location[len(lists) :]}"
    return location


def relay(request: web.Request, reply) -> web.Response:
    """The agent's answer, passed back."""
    headers = {}
    if reply.content_type:
        headers["Content-Type"] = reply.content_type
    location = page_location(request, reply.location)
    if location:
        headers["Location"] = location
    return web.Response(status=reply.status, body=reply.body, headers=headers)


async def forward(
    request: web.Request,
    method: str,
    path: str,
    refresh: str | None = None,
    **refresh_args,
) -> web.Response:
    """Send the request's JSON body to an agent path; refresh the index after."""
    body = await read_json(request) if request.can_read_body else None
    reply = await context.agent(request).vcalm(method, path, body)
    if refresh and reply.ok:
        await context.index(request).refresh(refresh, **refresh_args)
    return relay(request, reply)


def instance(request: web.Request, kind: str) -> str:
    """The path of a configured instance of the agent."""
    settings = context.settings(request)
    return {
        "issuer": f"/issuers/{q(settings.issuer)}",
        "verifier": f"/verifiers/{q(settings.verifier)}",
        "holder": f"/holders/{q(settings.holder)}",
        "status": f"/statuses/{q(settings.status)}",
    }[kind]


def indexed(request: web.Request, kind: str, parent: str | None = None) -> list:
    """The index's summaries of a kind."""
    index = context.index(request)
    return context.storage(request).records(index.tenant, kind, parent)


# Workflows and exchanges (VCALM 3.6)


async def list_workflows(request: web.Request) -> web.Response:
    """GET /workflows: the indexed workflows, with their exchange counts."""
    storage = context.storage(request)
    tenant = context.index(request).tenant
    return json_response(
        [
            {**workflow, "exchanges": storage.count(tenant, EXCHANGES, workflow["id"])}
            for workflow in indexed(request, WORKFLOWS)
        ]
    )


@handler
async def create_workflow(request: web.Request) -> web.Response:
    """POST /workflows: create a workflow on the agent."""
    return await forward(request, "POST", "/workflows", refresh=WORKFLOWS)


def workflow_path(request: web.Request) -> str:
    """The agent path of the workflow in the request path."""
    return f"/workflows/{q(request.match_info['localWorkflowId'])}"


def exchange_path(request: web.Request) -> str:
    """The agent path of the exchange in the request path."""
    return (
        f"{workflow_path(request)}/exchanges/{q(request.match_info['localExchangeId'])}"
    )


@handler
async def get_workflow(request: web.Request) -> web.Response:
    """GET /workflows/{id}: the agent's workflow."""
    return relay(
        request, await context.agent(request).vcalm("GET", workflow_path(request))
    )


async def list_exchanges(request: web.Request) -> web.Response:
    """GET /workflows/{id}/exchanges: the workflow's indexed exchanges."""
    return json_response(
        indexed(request, EXCHANGES, request.match_info["localWorkflowId"])
    )


@handler
async def create_exchange(request: web.Request) -> web.Response:
    """POST /workflows/{id}/exchanges: create an exchange on the agent."""
    return await forward(
        request,
        "POST",
        workflow_path(request) + "/exchanges",
        refresh=EXCHANGES,
        workflow_id=request.match_info["localWorkflowId"],
    )


@handler
async def get_exchange(request: web.Request) -> web.Response:
    """GET /workflows/{id}/exchanges/{id}: its state, with its URL on the agent."""
    path = exchange_path(request)
    reply = await context.agent(request).vcalm("GET", path)
    state = reply.json()
    if reply.ok and isinstance(state, dict):
        return json_response({**state, "url": context.agent(request).public(path)})
    return relay(request, reply)


@handler
async def get_exchange_request(request: web.Request) -> web.Response:
    """GET .../vpr: the exchange's current request."""
    reply = await context.agent(request).vcalm("GET", exchange_path(request) + "/request")
    return relay(request, reply)


@handler
async def get_exchange_protocols(request: web.Request) -> web.Response:
    """GET .../protocols: the exchange's protocols."""
    reply = await context.agent(request).vcalm(
        "GET", exchange_path(request) + "/protocols"
    )
    return relay(request, reply)


# Credentials (VCALM 3.2, 3.3, appendix E)


async def list_credentials(request: web.Request) -> web.Response:
    """GET /credentials: the indexed credentials of the console's issuer."""
    issuer = context.settings(request).issuer
    return json_response(
        [c for c in indexed(request, CREDENTIALS) if c.get("issuerId") == issuer]
    )


@handler
async def issue_credential(request: web.Request) -> web.Response:
    """POST /credentials/issue: issue with the console's issuer."""
    path = instance(request, "issuer") + "/credentials/issue"
    return await forward(request, "POST", path, refresh=CREDENTIALS)


@handler
async def verify_credential(request: web.Request) -> web.Response:
    """POST /credentials/verify: verify with the console's verifier."""
    return await forward(
        request, "POST", instance(request, "verifier") + "/credentials/verify"
    )


@handler
async def update_status(request: web.Request) -> web.Response:
    """POST /credentials/status: update a status with the console's status instance."""
    path = instance(request, "status") + "/credentials/status"
    return await forward(request, "POST", path, refresh=STATUS_LISTS)


def credential_path(request: web.Request) -> str:
    """The agent path of the credential in the request path."""
    return f"{instance(request, 'issuer')}/credentials/{q(request.match_info['id'])}"


@handler
async def get_credential(request: web.Request) -> web.Response:
    """GET /credentials/{id}: a credential the console's issuer keeps."""
    return relay(
        request, await context.agent(request).vcalm("GET", credential_path(request))
    )


@handler
async def delete_credential(request: web.Request) -> web.Response:
    """DELETE /credentials/{id}: delete it on the agent."""
    reply = await context.agent(request).vcalm("DELETE", credential_path(request))
    if reply.ok:
        await context.index(request).refresh(CREDENTIALS)
    return relay(request, reply)


# Presentations (VCALM 3.3.2, 3.5)


@handler
async def list_presentations(request: web.Request) -> web.Response:
    """GET /presentations: the console's holder's presentations, from the agent."""
    path = instance(request, "holder") + "/presentations"
    return relay(request, await context.agent(request).vcalm("GET", path))


@handler
async def create_presentation(request: web.Request) -> web.Response:
    """POST /presentations: create one with the console's holder."""
    return await forward(request, "POST", instance(request, "holder") + "/presentations")


@handler
async def verify_presentation(request: web.Request) -> web.Response:
    """POST /presentations/verify: verify with the console's verifier."""
    path = instance(request, "verifier") + "/presentations/verify"
    return await forward(request, "POST", path)


# Status lists (appendix E)


async def list_status_lists(request: web.Request) -> web.Response:
    """GET /status-lists: the indexed lists of the console's status instance."""
    status = context.settings(request).status
    return json_response(
        [s for s in indexed(request, STATUS_LISTS) if s.get("statusId") == status]
    )


@handler
async def create_status_list(request: web.Request) -> web.Response:
    """POST /status-lists: create one with the console's status instance."""
    path = instance(request, "status") + "/status-lists"
    return await forward(request, "POST", path, refresh=STATUS_LISTS)


@handler
async def get_status_list(request: web.Request) -> web.Response:
    """GET /status-lists/{id}: the list's status list credential, from the agent."""
    status = context.settings(request).status
    record = context.storage(request).record(
        context.index(request).tenant,
        STATUS_LISTS,
        f"{status}/{request.match_info['statusListId']}",
    )
    url = (record or {}).get("url")
    if not url:
        raise Problem("status list not found", status=404, title="Not Found")
    return relay(request, await context.agent(request).vcalm("GET", url))


# Identifiers


async def list_identifiers(request: web.Request) -> web.Response:
    """GET /identifiers: the DIDs of the agent's instances."""
    settings = context.settings(request)
    chosen = {("issuer", settings.issuer), ("holder", settings.holder)}
    return json_response(
        [
            {**entry, "console": (entry.get("role"), entry.get("instance")) in chosen}
            for entry in indexed(request, IDENTIFIERS)
        ]
    )


@handler
async def resolve_did(request: web.Request) -> web.Response:
    """GET /identifiers/{did}: the agent's DID resolution result."""
    reply = await context.agent(request).vcalm(
        "GET",
        "/1.0/identifiers/" + q(request.match_info["did"]),
        accept="application/did-resolution",
    )
    return relay(request, reply)
