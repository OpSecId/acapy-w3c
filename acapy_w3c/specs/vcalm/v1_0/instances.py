"""Issuer instances.

Spec: VCALM v1.0, 2.3 Instances: "it is the instance that is configured to
know which cryptographic key to use for issuance, whether or not a status
list is involved, the type of credential to issue, the credential format,
and what additional options are possible on the endpoint."
https://www.w3.org/TR/vcalm/#instances

Instances come from the plugin configuration (``issuers`` and
``statuses``), with defaults. Each issuer instance has its own Ed25519 key,
kept in Askar, and issues as the did:key DID of that key. An issuer instance
with ``status`` adds a BitstringStatusListEntry per status purpose to each
credential, from lists kept by the named status instance. A status instance
signs its status list credentials with the key of its ``issuer`` instance.
"""

from dataclasses import dataclass

from ....common.store import Store
from ...vc_data_integrity.v1_0.algorithms import CRYPTOSUITES
from ...vc_di_eddsa.v1_0.common import Ed25519Signer, did_key

DEFAULT_ISSUERS = (
    {"id": "rdfc", "cryptosuites": ["eddsa-rdfc-2022"]},
    {"id": "jcs", "cryptosuites": ["eddsa-jcs-2022"]},
    {"id": "multi", "cryptosuites": ["eddsa-rdfc-2022", "eddsa-jcs-2022"]},
    {
        "id": "status",
        "cryptosuites": ["eddsa-rdfc-2022"],
        "status": {"service": "default", "statusPurposes": ["revocation"]},
    },
)
DEFAULT_STATUSES = ({"id": "default", "issuer": "status"},)


@dataclass(frozen=True)
class IssuerInstance:
    """A configured issuer instance."""

    id: str
    cryptosuites: tuple[str, ...]
    # The status instance that allocates entries, and the purposes to add
    status_service: str | None = None
    status_purposes: tuple[str, ...] = ()


@dataclass(frozen=True)
class StatusInstance:
    """A configured status instance (VCALM Appendix E)."""

    id: str
    # The issuer instance whose key signs the status list credentials
    issuer: str


def issuer_instances(configured) -> dict[str, IssuerInstance]:
    """The issuer instances by id, from configuration or the defaults."""
    instances = {}
    for entry in configured or DEFAULT_ISSUERS:
        suites = tuple(entry.get("cryptosuites") or ("eddsa-rdfc-2022",))
        unknown = [s for s in suites if s not in CRYPTOSUITES]
        if unknown:
            raise ValueError(f"issuer {entry.get('id')}: unknown cryptosuites {unknown}")
        status = entry.get("status") or {}
        instances[str(entry["id"])] = IssuerInstance(
            str(entry["id"]),
            suites,
            status.get("service"),
            tuple(status.get("statusPurposes") or ()),
        )
    return instances


def status_instances(configured) -> dict[str, StatusInstance]:
    """The status instances by id, from configuration or the defaults."""
    return {
        str(entry["id"]): StatusInstance(str(entry["id"]), str(entry["issuer"]))
        for entry in configured or DEFAULT_STATUSES
    }


async def signer_for(store: Store, instance_id: str) -> tuple[str, Ed25519Signer]:
    """The instance's issuer DID and a signer for its verification method."""
    key = await store.ed25519_key(f"issuer:{instance_id}")
    did, verification_method = did_key(key)
    return did, Ed25519Signer(key, verification_method)
