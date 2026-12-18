"""VCALM instances and records on ACA-Py's admin API.

Instances (``instances``) are created, listed and deleted here: VCALM
defines no endpoints for them (2.3 Instances).

VCALM defines no endpoints that list an implementation's workflows,
exchanges, credentials or status lists: a coordinator keeps track of what it
made (VCALM v1.0, 2.2 Services). These admin endpoints are an extension of
this implementation, for a coordinator that indexes the records of an agent
it did not make them all through.

Each endpoint reads the caller's profile: the base wallet, or with
multitenancy the tenant wallet its Bearer token names. Results are
summaries: no keys, variables or credential bodies; the VCALM API gives
the full objects at the URLs listed.

Every list is paged with ``limit`` and ``offset`` over a stable order.
"""

from types import SimpleNamespace

from acapy_agent.admin.decorators.auth import tenant_authentication
from acapy_agent.messaging.models.openapi import OpenAPISchema
from aiohttp import web
from aiohttp_apispec import docs, match_info_schema, querystring_schema, response_schema
from marshmallow import fields, validate

from ....common.config import Config
from ....common.server import CONFIG_KEY, PROFILE_KEY
from . import http, instances
from .http import BadRequest, problem_response
from .services import holder, issuer, status
from .workflows import exchanges

TAG = "vcalm"
PREFIX = "/w3c/vcalm"
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000


class PageQuerySchema(OpenAPISchema):
    """Paging of a list."""

    limit = fields.Int(
        required=False,
        load_default=DEFAULT_LIMIT,
        validate=validate.Range(min=1, max=MAX_LIMIT),
        metadata={"description": "Most results to return", "example": 100},
    )
    offset = fields.Int(
        required=False,
        load_default=0,
        validate=validate.Range(min=0),
        metadata={"description": "Results to skip", "example": 0},
    )


class CredentialsQuerySchema(PageQuerySchema):
    """Paging, and the issuer instance."""

    issuerId = fields.Str(
        required=False, metadata={"description": "Only this issuer instance's"}
    )


class StatusListsQuerySchema(PageQuerySchema):
    """Paging, and the status instance."""

    statusId = fields.Str(
        required=False, metadata={"description": "Only this status instance's"}
    )


class WorkflowMatchSchema(OpenAPISchema):
    """The workflow in the path."""

    localWorkflowId = fields.Str(
        required=True, metadata={"description": "Local workflow identifier"}
    )


class ResultsSchema(OpenAPISchema):
    """A page of results."""

    results = fields.List(fields.Dict(), metadata={"description": "Summaries"})


def plugin_view(request: web.Request) -> SimpleNamespace:
    """The plugin's public server, as seen from the caller's profile.

    The VCALM helpers read the configuration, profile and store from
    ``request.app``; this gives them the caller's profile, so URLs are the
    public server's and records are the caller's wallet's.
    """
    profile = request["context"].profile
    return SimpleNamespace(
        app={CONFIG_KEY: Config.from_settings(profile.settings), PROFILE_KEY: profile},
        match_info={},
    )


def page(request: web.Request, results: list) -> web.Response:
    """The page of results that ``limit`` and ``offset`` ask for."""
    query = request["querystring"]
    start = query["offset"]
    return web.json_response({"results": results[start : start + query["limit"]]})


@docs(tags=[TAG], summary="List workflows")
@querystring_schema(PageQuerySchema())
@response_schema(ResultsSchema(), 200, description="")
@tenant_authentication
async def list_workflows(request: web.Request) -> web.Response:
    """GET /w3c/vcalm/workflows: the workflows, by id."""
    view = plugin_view(request)
    found = await http.store(view).find(exchanges.WORKFLOWS)
    return page(
        request,
        [
            {
                "id": workflow["id"],
                "url": exchanges.workflow_url(view, workflow["id"]),
                "initialStep": workflow.get("initialStep"),
                "steps": list(workflow.get("steps", {})),
            }
            for workflow in sorted(found, key=lambda w: w["id"])
        ],
    )


@docs(tags=[TAG], summary="List the exchanges of a workflow")
@match_info_schema(WorkflowMatchSchema())
@querystring_schema(PageQuerySchema())
@response_schema(ResultsSchema(), 200, description="")
@tenant_authentication
async def list_exchanges(request: web.Request) -> web.Response:
    """GET /w3c/vcalm/workflows/{id}/exchanges: newest expiry first."""
    view = plugin_view(request)
    store = http.store(view)
    workflow_id = request.match_info["localWorkflowId"]
    if await store.get(exchanges.WORKFLOWS, workflow_id) is None:
        raise web.HTTPNotFound(reason="workflow not found")
    found = await store.find(exchanges.EXCHANGES, {"workflowId": workflow_id})
    return page(
        request,
        [
            {
                **{
                    name: exchange[name]
                    for name in (
                        "id",
                        "step",
                        "state",
                        "sequence",
                        "expires",
                        "lastError",
                    )
                    if name in exchange
                },
                "url": exchanges.exchange_url(view, workflow_id, exchange["id"]),
            }
            for exchange in sorted(
                found, key=lambda e: (e["expires"], e["id"]), reverse=True
            )
        ],
    )


@docs(tags=[TAG], summary="List stored issued credentials")
@querystring_schema(CredentialsQuerySchema())
@response_schema(ResultsSchema(), 200, description="")
@tenant_authentication
async def list_credentials(request: web.Request) -> web.Response:
    """GET /w3c/vcalm/credentials: the credentials kept by issuer instances."""
    view = plugin_view(request)
    issuer_id = request["querystring"].get("issuerId")
    found = await http.store(view).find(
        issuer.CREDENTIALS, {"issuer": issuer_id} if issuer_id else None
    )
    results = []
    for record in found:
        credential = record["verifiableCredential"]
        results.append(
            {
                "id": record.get("id") or credential.get("id"),
                "issuerId": record["issuer"],
                "type": credential.get("type"),
                "validFrom": credential.get("validFrom"),
            }
        )
    return page(request, sorted(results, key=lambda r: (r["issuerId"], r["id"])))


@docs(tags=[TAG], summary="List status lists")
@querystring_schema(StatusListsQuerySchema())
@response_schema(ResultsSchema(), 200, description="")
@tenant_authentication
async def list_status_lists(request: web.Request) -> web.Response:
    """GET /w3c/vcalm/status-lists: the status lists of status instances."""
    view = plugin_view(request)
    status_id = request["querystring"].get("statusId")
    found = await http.store(view).find(
        status.LISTS, {"statusId": status_id} if status_id else None
    )
    return page(
        request,
        [
            {
                "id": record["id"],
                "statusId": record["statusId"],
                "url": record.get("url"),
                "statusPurpose": record["statusPurpose"],
                "allocated": len(record["allocated"]),
                "version": record["version"],
                "validFrom": record.get("validFrom"),
            }
            for record in sorted(found, key=lambda r: (r["statusId"], r["id"]))
        ],
    )


@docs(tags=[TAG], summary="List the DIDs of issuer, status and holder instances")
@querystring_schema(PageQuerySchema())
@response_schema(ResultsSchema(), 200, description="")
@tenant_authentication
async def list_identifiers(request: web.Request) -> web.Response:
    """GET /w3c/vcalm/identifiers: each instance's DID.

    Issuers first, with the status entries they add (``status``); then
    status instances, with the DID of the issuer instance that signs their
    status list credentials; then holders.
    """
    view = plugin_view(request)
    store = http.store(view)
    results = []
    issuer_dids = {}
    for entry in await instances.all_instances(store):
        if entry["type"] == "issuer":
            instance = instances.issuer_instance(entry)
            did, signer = await instances.signer_for(store, instance)
            issuer_dids[instance.id] = did
            result = {
                "id": did,
                "role": "issuer",
                "instance": instance.id,
                "verificationMethod": signer.verification_method,
                "cryptosuites": list(instance.cryptosuites),
            }
            if instance.status_service:
                result["status"] = {
                    "service": instance.status_service,
                    "statusPurposes": list(instance.status_purposes),
                }
                if instance.index_allocator:
                    result["status"]["indexAllocator"] = instance.index_allocator
            results.append(result)
        elif entry["type"] == "status":
            results.append(
                {
                    "id": issuer_dids.get(entry["issuer"]),
                    "role": "status",
                    "instance": entry["id"],
                    "issuer": entry["issuer"],
                }
            )
        elif entry["type"] == "holder":
            did, signer = await holder.signer_for(view, entry["id"])
            results.append(
                {
                    "id": did,
                    "role": "holder",
                    "instance": entry["id"],
                    "verificationMethod": signer.verification_method,
                }
            )
    return page(request, results)


# Instances


PATHS = {
    "issuer": "issuers",
    "status": "statuses",
    "holder": "holders",
    "verifier": "verifiers",
}


def instance_view(view, entry: dict) -> dict:
    """An instance as the admin API shows it: the entry and its public URL."""
    base = http.config(view).public_url
    kind = entry["type"]
    url = (
        f"{base}/workflows"
        if kind == "workflows"
        else f"{base}/{PATHS[kind]}/{entry['id']}"
    )
    return {**entry, "url": url}


class InstanceMatchSchema(OpenAPISchema):
    """The instance in the path."""

    type = fields.Str(
        required=True,
        validate=validate.OneOf(instances.TYPES),
        metadata={"description": "Instance type"},
    )
    id = fields.Str(required=True, metadata={"description": "Instance identifier"})


@docs(
    tags=[TAG],
    summary="Create instances",
    description=(
        "The body is a list of instances, created together: each has a type "
        "(issuer, status, holder, verifier or workflows), an id (except "
        "workflows), an optional controller DID and the settings of its type. "
        "See the plugin README."
    ),
)
@response_schema(ResultsSchema(), 201, description="")
@tenant_authentication
async def create_instances(request: web.Request) -> web.Response:
    """POST /w3c/vcalm/instances: create instances in the caller's wallet."""
    view = plugin_view(request)
    try:
        body = await request.json()
    except ValueError:
        return problem_response(BadRequest("the body is not JSON"))
    try:
        created = await instances.create(http.store(view), body)
    except BadRequest as error:
        return problem_response(error)
    return web.json_response(
        {"results": [instance_view(view, entry) for entry in created]}, status=201
    )


@docs(tags=[TAG], summary="List instances")
@querystring_schema(PageQuerySchema())
@response_schema(ResultsSchema(), 200, description="")
@tenant_authentication
async def list_instances(request: web.Request) -> web.Response:
    """GET /w3c/vcalm/instances: the instances, by type then id."""
    view = plugin_view(request)
    found = await instances.all_instances(http.store(view))
    return page(request, [instance_view(view, entry) for entry in found])


@docs(tags=[TAG], summary="Delete an instance")
@match_info_schema(InstanceMatchSchema())
@tenant_authentication
async def delete_instance(request: web.Request) -> web.Response:
    """DELETE /w3c/vcalm/instances/{type}/{id}: delete an instance (not its key)."""
    return await deleted(request, request.match_info["type"], request.match_info["id"])


@docs(tags=[TAG], summary="Delete the workflow service instance")
@tenant_authentication
async def delete_workflow_service(request: web.Request) -> web.Response:
    """DELETE /w3c/vcalm/instances/workflows: delete the workflow service instance."""
    return await deleted(request, "workflows", None)


async def deleted(request: web.Request, kind: str, instance_id: str | None):
    """Delete an instance: 204, or a problem."""
    try:
        await instances.delete(http.store(plugin_view(request)), kind, instance_id)
    except BadRequest as error:
        return problem_response(error)
    return web.Response(status=204)


async def register(app: web.Application) -> None:
    """Add the list endpoints to ACA-Py's admin server."""
    app.add_routes(
        [
            web.get(PREFIX + "/workflows", list_workflows, allow_head=False),
            web.get(
                PREFIX + "/workflows/{localWorkflowId}/exchanges",
                list_exchanges,
                allow_head=False,
            ),
            web.get(PREFIX + "/credentials", list_credentials, allow_head=False),
            web.get(PREFIX + "/status-lists", list_status_lists, allow_head=False),
            web.get(PREFIX + "/identifiers", list_identifiers, allow_head=False),
            web.post(PREFIX + "/instances", create_instances),
            web.get(PREFIX + "/instances", list_instances, allow_head=False),
            web.delete(PREFIX + "/instances/workflows", delete_workflow_service),
            web.delete(PREFIX + "/instances/{type}/{id}", delete_instance),
        ]
    )


def post_process_routes(app: web.Application) -> None:
    """Describe the tag in the admin Swagger."""
    swagger = app._state["swagger_dict"]
    swagger.setdefault("tags", []).append(
        {
            "name": TAG,
            "description": "Verifiable Credential API for Lifecycle Management",
            "externalDocs": {
                "description": "Specification",
                "url": "https://www.w3.org/TR/vcalm/",
            },
        }
    )
