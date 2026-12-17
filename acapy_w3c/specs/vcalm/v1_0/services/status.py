"""The status service: Bitstring Status List lists, entries and updates.

Spec: VCALM v1.0, Appendix E Status List Management
https://www.w3.org/TR/vcalm/#status-list-management
Status mechanism: Bitstring Status List v1.0
https://www.w3.org/TR/vc-bitstring-status-list/

Each status instance keeps its lists under
``/statuses/{statusId}/status-lists/{listId}``; that URL is the list's
statusListCredential. Records (Askar, or memory without a profile):

- ``status-list``: a list (purpose, index allocator, statuses by index,
  allocated indexes, version).
- ``status-list-credential``: the secured list credential of a version
  (3.1 Generate Algorithm), made again after an update.
- ``status-allocator``: the list a status instance currently assigns
  indexes from, per index allocator and purpose.
- ``status-entry``: the entries assigned to a credential, by credentialId.
"""

import re
import secrets
import uuid
from datetime import datetime, timezone

from aiohttp import web

from .....common.problems import ProblemError
from ....vc_bitstring_status_list.v1_0 import algorithms
from .. import http
from ..http import BadRequest, handler, json_response
from ..instances import issuer_instances, signer_for, status_instances

LISTS = "status-list"
LIST_CREDENTIALS = "status-list-credential"
ALLOCATORS = "status-allocator"
ENTRIES = "status-entry"
DEFAULT_ALLOCATOR = "default"
LIST_ID = re.compile(r"[A-Za-z0-9._~-]{1,128}")
V2_CONTEXT = "https://www.w3.org/ns/credentials/v2"

# CreateStatusListRequest (oas.yaml) plus indexAllocator (VCALM E.1)
CREATE_LIST_KEYS = {"statusPurpose", "id", "indexAllocator", "options"}
# UpdateCredentialStatusRequest (oas.yaml)
UPDATE_KEYS = {"credentialId", "credentialStatus", "status", "indexAllocator"}
UPDATE_ENTRY_KEYS = {
    "id",
    "type",
    "statusPurpose",
    "statusListIndex",
    "statusListCredential",
}


def now() -> str:
    """The current time as a dateTimeStamp in UTC, to the second."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def instance_of(request: web.Request, status_id: str | None = None):
    """The status instance named in the path (or given); 404 if there is none."""
    status_id = status_id or request.match_info["statusId"]
    instance = status_instances(http.config(request).statuses).get(status_id)
    if instance is None:
        raise BadRequest("no such status instance", status=404, title="Not Found")
    return instance


def lists_url(request: web.Request, instance) -> str:
    """The URL new status lists of an instance are published under.

    On the dashboard server its status instance publishes at
    ``/status-lists``; otherwise at ``/statuses/{statusId}/status-lists``.
    """
    config = http.config(request)
    if request.app.get(http.DASHBOARD_KEY) and instance.id == dashboard_status(config):
        return f"{config.dashboard_url}/status-lists"
    return f"{config.server_url}/statuses/{instance.id}/status-lists"


def dashboard_status(config) -> str | None:
    """The status instance behind the dashboard's /status-lists, if any."""
    if config.dashboard_url is None:
        return None
    return str((config.dashboard or {}).get("status") or "default")


def list_url(request: web.Request, instance, record: dict) -> str:
    """The URL of a list: the one it was made with, kept in its record."""
    return record.get("url") or f"{lists_url(request, instance)}/{record['id']}"


def record_key(instance, list_id: str) -> str:
    """The record name of a list."""
    return f"{instance.id}/{list_id}"


async def create_list(
    request: web.Request, instance, purpose: str, list_id=None, allocator=None
) -> dict:
    """A new, empty status list record."""
    list_id = list_id or uuid.uuid4().hex
    record = {
        "id": list_id,
        "statusId": instance.id,
        "statusPurpose": purpose,
        "indexAllocator": allocator or DEFAULT_ALLOCATOR,
        "statuses": {},
        "allocated": [],
        "version": 0,
        "validFrom": now(),
        "url": f"{lists_url(request, instance)}/{list_id}",
    }
    if not await http.store(request).insert(
        LISTS, record_key(instance, list_id), record, {"statusId": instance.id}
    ):
        raise BadRequest(f"a status list {list_id!r} exists already")
    return record


async def list_credential(request: web.Request, instance, record: dict) -> dict:
    """The secured status list credential of the record's current version.

    Bitstring Status List 3.1 Generate Algorithm; 3.6: the list is secured
    with the same mechanism as the credentials of the signing issuer
    instance.
    """
    from .issuer import secure

    store = http.store(request)
    name = record_key(instance, record["id"])
    cached = await store.get(LIST_CREDENTIALS, name)
    if cached is not None and cached.get("version") == record["version"]:
        return cached["verifiableCredential"]
    signing = issuer_instances(http.config(request).issuers).get(instance.issuer)
    if signing is None:
        raise BadRequest(
            f"status instance {instance.id}: no issuer instance {instance.issuer!r}",
            status=500,
            title="Internal Server Error",
        )
    did, _ = await signer_for(store, signing)
    url = list_url(request, instance, record)
    unsigned = {
        "@context": [V2_CONTEXT],
        # 2.2 id: "MAY express an id property that matches the value
        # specified in statusListCredential"
        "id": url,
        "type": ["VerifiableCredential", algorithms.LIST_CREDENTIAL_TYPE],
        "issuer": did,
        "validFrom": record["validFrom"],
        "credentialSubject": {
            "id": f"{url}#list",
            "type": algorithms.LIST_TYPE,
            "statusPurpose": record["statusPurpose"],
        },
    }
    statuses = {int(index): value for index, value in record["statuses"].items()}

    async def secure_list(credential: dict) -> dict:
        return await secure(store, signing, credential)

    secured = await algorithms.generate(unsigned, statuses, secure_list)
    await store.put(
        LIST_CREDENTIALS,
        name,
        {"version": record["version"], "verifiableCredential": secured},
    )
    return secured


async def allocate(
    request: web.Request,
    status_id: str,
    purpose: str,
    credential_id=None,
    allocator=None,
) -> dict:
    """A BitstringStatusListEntry for a new credential.

    The index is random within the list (2.1: "Implementations SHOULD assign
    indexes randomly"), not one already assigned. A full list is replaced by
    a new one. ``allocator`` names the index-allocation context (VCALM E.1
    indexAllocator); without one the default context is used.
    """
    instance = instance_of(request, status_id)
    store = http.store(request)
    allocator = allocator or DEFAULT_ALLOCATOR
    allocator_key = f"{instance.id}/{allocator}/{purpose}"
    current = await store.get(ALLOCATORS, allocator_key)
    record = None
    if current is not None:
        record = await store.get(LISTS, record_key(instance, current["list"]))
    if record is None or len(record["allocated"]) >= algorithms.MIN_ENTRIES:
        record = await create_list(request, instance, purpose, allocator=allocator)
        await store.put(ALLOCATORS, allocator_key, {"list": record["id"]})
    taken = set(record["allocated"])
    index = secrets.randbelow(algorithms.MIN_ENTRIES)
    while index in taken:
        index = secrets.randbelow(algorithms.MIN_ENTRIES)
    record["allocated"].append(index)
    await store.put(
        LISTS, record_key(instance, record["id"]), record, {"statusId": instance.id}
    )
    url = list_url(request, instance, record)
    entry = {
        # 2.1 id: "It MUST NOT be the URL for the status list."
        "id": f"{url}#{index}",
        "type": algorithms.ENTRY_TYPE,
        "statusPurpose": purpose,
        "statusListIndex": str(index),
        "statusListCredential": url,
    }
    if credential_id is not None:
        name = f"{instance.id}/{credential_id}"
        known = await store.get(ENTRIES, name) or {"entries": []}
        known["entries"].append(entry)
        await store.put(ENTRIES, name, known)
    return entry


def local_list_ids(config, url: str) -> tuple[str, str] | None:
    """The status instance and list ids of a list URL this plugin publishes."""
    dashboard = config.dashboard_url
    if dashboard and url.startswith(f"{dashboard}/status-lists/"):
        return dashboard_status(config), url[len(f"{dashboard}/status-lists/") :]
    prefix = f"{config.server_url}/statuses/"
    if not url.startswith(prefix):
        return None
    status_id, _, rest = url[len(prefix) :].partition("/status-lists/")
    return (status_id, rest) if rest else None


async def local_list(request: web.Request, url: str):
    """The status list credential at a URL this plugin publishes, or None."""
    ids = local_list_ids(http.config(request), url)
    if ids is None:
        return None
    status_id, rest = ids
    instance = status_instances(http.config(request).statuses).get(status_id)
    if instance is None:
        return None
    record = await http.store(request).get(LISTS, record_key(instance, rest))
    if record is None:
        raise ProblemError(algorithms.STATUS_RETRIEVAL_ERROR, f"{url} was not found")
    return await list_credential(request, instance, record)


@handler
async def create_status_list(request: web.Request) -> web.Response:
    """Create a status list.

    POST /statuses/{statusId}/status-lists
    Spec: E.1 Create Status List
    https://www.w3.org/TR/vcalm/#create-status-list
    """
    instance = instance_of(request)
    body = await http.read_json(request)
    http.only_keys(body, CREATE_LIST_KEYS, "the request body")
    purpose = body.get("statusPurpose")
    if not isinstance(purpose, str) or not purpose:
        raise BadRequest("statusPurpose is not a string")
    allocator = body.get("indexAllocator")
    if allocator is not None and not isinstance(allocator, str):
        raise BadRequest("indexAllocator is not a string")
    # No options are understood (VCALM 2.4)
    http.options_of(body, set())
    list_id = None
    if "id" in body:
        base = lists_url(request, instance) + "/"
        given = body["id"]
        if not isinstance(given, str) or not given.startswith(base):
            raise BadRequest(f"id is not a URL under {base}")
        list_id = given[len(base) :]
        if not LIST_ID.fullmatch(list_id):
            raise BadRequest(f"id: {list_id!r} is not a valid list name")
    record = await create_list(request, instance, purpose, list_id, allocator)
    if allocator is not None:
        await http.store(request).put(
            ALLOCATORS, f"{instance.id}/{allocator}/{purpose}", {"list": record["id"]}
        )
    secured = await list_credential(request, instance, record)
    response = json_response({"verifiableCredential": secured, "id": secured["id"]}, 201)
    response.headers["Location"] = secured["id"]
    return response


@handler
async def get_status_list(request: web.Request) -> web.Response:
    """Get a status list credential.

    GET /statuses/{statusId}/status-lists/{id}
    Spec: E.2 Get Status List
    https://www.w3.org/TR/vcalm/#get-status-list
    """
    instance = instance_of(request)
    record = await http.store(request).get(
        LISTS, record_key(instance, request.match_info["id"])
    )
    if record is None:
        raise BadRequest("status list not found", status=404, title="Not Found")
    return json_response(await list_credential(request, instance, record))


def check_update(body: dict) -> dict:
    """The credentialStatus of an UpdateCredentialStatusRequest, checked."""
    http.only_keys(body, UPDATE_KEYS, "the request body")
    for name in ("credentialId", "credentialStatus", "status"):
        if name not in body:
            raise BadRequest(f"the request body has no {name}")
    if not isinstance(body["credentialId"], str):
        raise BadRequest("credentialId is not a string")
    if not isinstance(body["status"], bool):
        raise BadRequest("status is not a boolean")
    if "indexAllocator" in body and not isinstance(body["indexAllocator"], str):
        raise BadRequest("indexAllocator is not a string")
    wanted = body["credentialStatus"]
    if not isinstance(wanted, dict):
        raise BadRequest("credentialStatus is not an object")
    http.only_keys(wanted, UPDATE_ENTRY_KEYS, "credentialStatus")
    for name in ("type", "statusPurpose"):
        if not isinstance(wanted.get(name), str):
            raise BadRequest(f"credentialStatus.{name} is not a string")
    if wanted["type"] != algorithms.ENTRY_TYPE:
        raise BadRequest(f"credentialStatus.type is not {algorithms.ENTRY_TYPE}")
    return wanted


def check_allocator(body: dict, record: dict) -> None:
    """The update names the allocation context of the entry's list, if any.

    VCALM E.1: "If an indexAllocator is supplied at list creation (or when
    indices are first assigned at issuance), subsequent status updates that
    depend on that allocation state MUST reuse the same indexAllocator value
    unless the implementation can unambiguously infer a single default
    allocator." An update that names another allocator is refused.
    """
    if "indexAllocator" not in body:
        return
    if body["indexAllocator"] != record.get("indexAllocator", DEFAULT_ALLOCATOR):
        raise BadRequest(
            "indexAllocator is not the allocator of the credential's status list"
        )


@handler
async def update_status(request: web.Request) -> web.Response:
    """Update the status of an issued credential.

    POST /statuses/{statusId}/credentials/status
    Spec: E.3 Update Status
    https://www.w3.org/TR/vcalm/#update-status
    """
    instance = instance_of(request)
    body = await http.read_json(request)
    wanted = check_update(body)
    store = http.store(request)
    known = await store.get(ENTRIES, f"{instance.id}/{body['credentialId']}")
    if known is None:
        raise BadRequest("credential not found", status=404, title="Not Found")
    matches = [
        entry
        for entry in known["entries"]
        if all(entry.get(name) == value for name, value in wanted.items())
    ]
    if not matches:
        raise BadRequest(
            "the credential has no status entry matching credentialStatus",
            status=404,
            title="Not Found",
        )
    records = {}
    for entry in matches:
        list_id = entry["statusListCredential"].rsplit("/", 1)[-1]
        records[list_id] = await store.get(LISTS, record_key(instance, list_id))
        check_allocator(body, records[list_id])
    for entry in matches:
        list_id = entry["statusListCredential"].rsplit("/", 1)[-1]
        name = record_key(instance, list_id)
        record = records[list_id]
        index = entry["statusListIndex"]
        value = 1 if body["status"] else 0
        # 2.1 revocation: "This status is not reversible."
        if record["statusPurpose"] == "revocation" and record["statuses"].get(index) == 1:
            if value == 0:
                raise BadRequest("a revocation status is not reversible")
            continue
        if record["statuses"].get(index, 0) != value:
            record["statuses"][index] = value
            record["version"] += 1
            await store.put(LISTS, name, record, {"statusId": record["statusId"]})
    return web.Response(status=200)
