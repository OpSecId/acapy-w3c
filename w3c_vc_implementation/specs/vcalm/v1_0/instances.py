"""VCALM instances, kept in the wallet.

Spec: VCALM v1.0, 2.3 Instances: "it is the instance that is configured to
know which cryptographic key to use for issuance, whether or not a status
list is involved, the type of credential to issue, the credential format,
and what additional options are possible on the endpoint."
https://www.w3.org/TR/vcalm/#instances

Instances are records in the wallet, created with the admin API
(``POST /w3c/vcalm/instances``); there are none until some are created. Each
has a ``type``:

- ``issuer``: ``cryptosuites`` (default ``eddsa-rdfc-2022``), ``keyType``
  (Ed25519, P-256 or P-384; default the first key type its cryptosuites all
  accept, and ECDSA cryptosuites need P-256 or P-384) and ``status``
  (``service``, the status instance that allocates its entries;
  ``statusPurposes``, one BitstringStatusListEntry per purpose; and
  ``indexAllocator``, the entries' index-allocation context, VCALM E.1).
  It issues as the did:key DID of its own key, kept in the wallet as
  ``issuer:<id>``, so an instance created again with the same id in the
  same wallet keeps its DID.
- ``status``: ``issuer``, the issuer instance whose key signs its status
  list credentials.
- ``holder``: the holder's key is kept as ``holder:<id>``.
- ``verifier``.
- ``workflows``: the workflow service (``/workflows``), at most one and
  without an ``id``; ``issuer`` is the issuer instance its workflows issue
  with.

Any instance may name a ``controller``, the DID that controls its root
capability (default ``zcap.controller``).
"""

import re
import time
from dataclasses import dataclass

from ....common import multikey
from ....common.multikey import KeySigner, did_key
from ....common.store import Store

# Importing the cryptosuite specs registers their cryptosuites
from ... import vc_di_ecdsa, vc_di_eddsa  # noqa: F401
from ...vc_data_integrity.v1_0.algorithms import CRYPTOSUITES
from .http import BadRequest

CATEGORY = "vcalm_instance"
TYPES = ("issuer", "status", "holder", "verifier", "workflows")
# An id is what a path segment carries without escaping
ID = re.compile(r"[A-Za-z0-9._~-]{1,100}")
FIELDS = {
    "issuer": {"cryptosuites", "keyType", "status"},
    "status": {"issuer"},
    "holder": set(),
    "verifier": set(),
    "workflows": {"issuer"},
}
STATUS_FIELDS = {"service", "statusPurposes", "indexAllocator"}


@dataclass(frozen=True)
class IssuerInstance:
    """An issuer instance."""

    id: str
    cryptosuites: tuple[str, ...]
    # The issuer key's type: Ed25519, P-256 or P-384
    key_type: str = multikey.ED25519
    # The status instance that allocates entries, and the purposes to add
    status_service: str | None = None
    status_purposes: tuple[str, ...] = ()
    # The index-allocation context of the entries it adds (VCALM E.1)
    index_allocator: str | None = None


@dataclass(frozen=True)
class StatusInstance:
    """A status instance (VCALM Appendix E)."""

    id: str
    # The issuer instance whose key signs the status list credentials
    issuer: str


def record_name(kind: str, instance_id: str | None) -> str:
    """The record name of an instance."""
    return kind if kind == "workflows" else f"{kind}:{instance_id}"


def name_of(entry: dict) -> str:
    """How an error names an instance: ``issuer rdfc``, ``workflows``."""
    kind = entry.get("type")
    return kind if kind == "workflows" else f"{kind} {entry.get('id')}"


def key_types(name: str) -> tuple[str, ...]:
    """The key types a cryptosuite signs with (Ed25519 if it names none)."""
    return getattr(CRYPTOSUITES[name], "key_types", (multikey.ED25519,))


def key_type_for(entry: dict, suites: tuple[str, ...]) -> str:
    """An issuer entry's key type: ``keyType``, or one all its suites accept."""
    accepted = [t for t in key_types(suites[0]) if all(t in key_types(s) for s in suites)]
    key_type = entry.get("keyType") or (accepted[0] if accepted else None)
    if key_type not in accepted:
        raise BadRequest(
            f"issuer {entry.get('id')}: no key type {key_type!r} for cryptosuites "
            f"{list(suites)}"
        )
    return key_type


def issuer_instance(entry: dict) -> IssuerInstance:
    """The issuer instance of an entry."""
    suites = tuple(entry.get("cryptosuites") or ("eddsa-rdfc-2022",))
    status = entry.get("status") or {}
    return IssuerInstance(
        str(entry["id"]),
        suites,
        key_type_for(entry, suites),
        status.get("service"),
        tuple(status.get("statusPurposes") or ()),
        status.get("indexAllocator"),
    )


def checked(entry) -> dict:
    """A new instance entry with its fields checked; BadRequest if it is not one."""
    if not isinstance(entry, dict):
        raise BadRequest("each instance is an object")
    kind = entry.get("type")
    if kind not in TYPES:
        raise BadRequest(f"type must be one of {', '.join(TYPES)}, not {kind!r}")
    allowed = {"type", "controller"} | FIELDS[kind]
    if kind != "workflows":
        allowed.add("id")
    unknown = sorted(set(entry) - allowed)
    if unknown:
        raise BadRequest(f"a {kind} instance has no {', '.join(unknown)}")
    if kind != "workflows" and not (
        isinstance(entry.get("id"), str) and ID.fullmatch(entry["id"])
    ):
        raise BadRequest(
            f"a {kind} instance needs an id of letters, digits, '.', '_', '~' or '-'"
        )
    controller = entry.get("controller")
    if controller is not None and not (
        isinstance(controller, str) and controller.startswith("did:")
    ):
        raise BadRequest(f"{name_of(entry)}: controller is not a DID")
    if kind in ("status", "workflows") and not isinstance(entry.get("issuer"), str):
        raise BadRequest(f"{name_of(entry)}: issuer names its issuer instance")
    if kind == "issuer":
        check_issuer(entry)
    return dict(entry)


def check_issuer(entry: dict) -> None:
    """Check an issuer entry's cryptosuites, key type and status."""
    suites = entry.get("cryptosuites", ["eddsa-rdfc-2022"])
    if not (
        isinstance(suites, list) and suites and all(isinstance(s, str) for s in suites)
    ):
        raise BadRequest(f"{name_of(entry)}: cryptosuites is a list of names")
    unknown = [s for s in suites if s not in CRYPTOSUITES]
    if unknown:
        raise BadRequest(f"{name_of(entry)}: unknown cryptosuites {unknown}")
    key_type_for(entry, tuple(suites))
    status = entry.get("status")
    if status is None:
        return
    if not isinstance(status, dict) or not isinstance(status.get("service"), str):
        raise BadRequest(f"{name_of(entry)}: status.service names its status instance")
    unknown = sorted(set(status) - STATUS_FIELDS)
    if unknown:
        raise BadRequest(f"{name_of(entry)}: status has no {', '.join(unknown)}")
    purposes = status.get("statusPurposes", [])
    if not (isinstance(purposes, list) and all(isinstance(p, str) for p in purposes)):
        raise BadRequest(f"{name_of(entry)}: statusPurposes is a list of purposes")


def references(entry: dict) -> list[tuple[str, str]]:
    """The (type, id) of the instances an entry needs."""
    if entry["type"] == "issuer" and entry.get("status"):
        return [("status", entry["status"]["service"])]
    if entry["type"] in ("status", "workflows"):
        return [("issuer", entry["issuer"])]
    return []


# Records


async def all_instances(store: Store) -> list[dict]:
    """Every instance of the wallet, by type then id."""
    found = [record["instance"] for record in await store.find(CATEGORY)]
    return sorted(found, key=lambda i: (TYPES.index(i["type"]), i.get("id") or ""))


async def find(store: Store, kind: str, instance_id: str | None = None) -> dict | None:
    """An instance entry, or None."""
    record = await store.get(CATEGORY, record_name(kind, instance_id))
    return record["instance"] if record else None


async def check_new(store: Store, new: list[dict], names: list[str]) -> None:
    """Refuse taken ids (409) and references to instances that do not exist."""
    for entry, name in zip(new, names, strict=True):
        if await store.get(CATEGORY, name) is not None:
            raise BadRequest(
                f"{name_of(entry)} exists already", status=409, title="Conflict"
            )
    batch = set(names)
    for entry in new:
        for kind, ref in references(entry):
            if (
                record_name(kind, ref) not in batch
                and await find(store, kind, ref) is None
            ):
                raise BadRequest(f"{name_of(entry)}: there is no {kind} instance {ref!r}")


async def create(store: Store, entries) -> list[dict]:
    """Create instances together; BadRequest (409 for a taken id) if any is refused.

    Every instance an entry names (a status service, a signing or workflow
    issuer) is one of the entries or an instance the wallet has already.
    Each issuer's key is made, or found, as it is created.
    """
    if not isinstance(entries, list) or not entries:
        raise BadRequest("the body is a non-empty list of instances")
    new = [checked(entry) for entry in entries]
    names = [record_name(e["type"], e.get("id")) for e in new]
    if len(set(names)) != len(names):
        raise BadRequest("the list names an instance twice")
    await check_new(store, new, names)
    now = int(time.time() * 1000)
    for entry, name in zip(new, names, strict=True):
        record = {"instance": entry, "meta": {"created": now, "updated": now}}
        if not await store.insert(CATEGORY, name, record, {"type": entry["type"]}):
            raise BadRequest(
                f"{name_of(entry)} exists already", status=409, title="Conflict"
            )
        if entry["type"] == "issuer":
            await signer_for(store, issuer_instance(entry))
    return new


async def delete(store: Store, kind: str, instance_id: str | None = None) -> None:
    """Delete an instance; 404 if there is none, 409 if another uses it."""
    entry = await find(store, kind, instance_id) if kind in TYPES else None
    if entry is None:
        raise BadRequest("no such instance", status=404, title="Not Found")
    for other in await all_instances(store):
        if (kind, instance_id) in references(other):
            raise BadRequest(
                f"{name_of(other)} uses {name_of(entry)}", status=409, title="Conflict"
            )
    await store.delete(CATEGORY, record_name(kind, instance_id))


async def issuer(store: Store, instance_id: str) -> IssuerInstance | None:
    """An issuer instance, or None."""
    entry = await find(store, "issuer", instance_id)
    return issuer_instance(entry) if entry else None


async def status(store: Store, instance_id: str) -> StatusInstance | None:
    """A status instance, or None."""
    entry = await find(store, "status", instance_id)
    return StatusInstance(entry["id"], entry["issuer"]) if entry else None


async def signer_for(store: Store, instance: IssuerInstance) -> tuple[str, KeySigner]:
    """The instance's issuer DID and a signer for its verification method.

    Ed25519 keys keep the name ``issuer:{id}``; other key types add the type.
    """
    name = f"issuer:{instance.id}"
    if instance.key_type != multikey.ED25519:
        name += f":{instance.key_type}"
    key = await store.key(name, multikey.KEY_TYPES[instance.key_type][0])
    did, verification_method = did_key(key)
    return did, KeySigner(key, verification_method)
