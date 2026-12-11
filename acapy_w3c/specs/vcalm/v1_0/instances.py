"""Issuer instances.

Spec: VCALM v1.0, 2.3 Instances: "it is the instance that is configured to
know which cryptographic key to use for issuance, whether or not a status
list is involved, the type of credential to issue, the credential format,
and what additional options are possible on the endpoint."
https://www.w3.org/TR/vcalm/#instances

Instances come from the plugin configuration (``issuers`` and
``statuses``), with defaults. Each issuer instance has its own key, kept
in Askar, and issues as the did:key DID of that key. The key type is the
entry's ``keyType`` (Ed25519, P-256 or P-384), or the first key type its
cryptosuites all accept; ECDSA cryptosuites need a P-256 or P-384 key. An issuer instance
with ``status`` adds a BitstringStatusListEntry per status purpose to each
credential, from lists kept by the named status instance. A status instance
signs its status list credentials with the key of its ``issuer`` instance.
"""

from dataclasses import dataclass

from ....common import multikey
from ....common.multikey import KeySigner, did_key
from ....common.store import Store

# Importing the cryptosuite specs registers their cryptosuites, which the
# default instances use
from ... import vc_di_ecdsa, vc_di_eddsa  # noqa: F401
from ...vc_data_integrity.v1_0.algorithms import CRYPTOSUITES

# The index-allocation context (VCALM E.1 indexAllocator) of the default
# status issuer's entries
DEFAULT_INDEX_ALLOCATOR = "urn:uuid:5f0c8a3e-7d2b-4c61-9a4e-2b8f1d6c3e70"
DEFAULT_ISSUERS = (
    {"id": "rdfc", "cryptosuites": ["eddsa-rdfc-2022"]},
    {"id": "jcs", "cryptosuites": ["eddsa-jcs-2022"]},
    {"id": "multi", "cryptosuites": ["eddsa-rdfc-2022", "eddsa-jcs-2022"]},
    {"id": "ecdsa-rdfc-p256", "cryptosuites": ["ecdsa-rdfc-2019"], "keyType": "P-256"},
    {"id": "ecdsa-rdfc-p384", "cryptosuites": ["ecdsa-rdfc-2019"], "keyType": "P-384"},
    {"id": "ecdsa-jcs-p256", "cryptosuites": ["ecdsa-jcs-2019"], "keyType": "P-256"},
    {"id": "ecdsa-jcs-p384", "cryptosuites": ["ecdsa-jcs-2019"], "keyType": "P-384"},
    {"id": "ecdsa-sd", "cryptosuites": ["ecdsa-sd-2023"], "keyType": "P-256"},
    # VC DI EdDSA Appendix A, the earlier Ed25519Signature2020 suite
    {"id": "ed25519-2020", "cryptosuites": ["Ed25519Signature2020"]},
    {
        "id": "status",
        "cryptosuites": ["eddsa-rdfc-2022"],
        "status": {
            "service": "default",
            "statusPurposes": ["revocation"],
            "indexAllocator": DEFAULT_INDEX_ALLOCATOR,
        },
    },
)
DEFAULT_STATUSES = ({"id": "default", "issuer": "status"},)
DEFAULT_HOLDERS = ({"id": "default"},)


@dataclass(frozen=True)
class IssuerInstance:
    """A configured issuer instance."""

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
            key_type_for(entry, suites),
            status.get("service"),
            tuple(status.get("statusPurposes") or ()),
            status.get("indexAllocator"),
        )
    return instances


def key_types(name: str) -> tuple[str, ...]:
    """The key types a cryptosuite signs with (Ed25519 if it names none)."""
    return getattr(CRYPTOSUITES[name], "key_types", (multikey.ED25519,))


def key_type_for(entry: dict, suites: tuple[str, ...]) -> str:
    """An issuer entry's key type: ``keyType``, or one all its suites accept."""
    accepted = [t for t in key_types(suites[0]) if all(t in key_types(s) for s in suites)]
    key_type = entry.get("keyType") or (accepted[0] if accepted else None)
    if key_type not in accepted:
        raise ValueError(
            f"issuer {entry.get('id')}: no key type {key_type!r} for cryptosuites "
            f"{list(suites)}"
        )
    return key_type


def status_instances(configured) -> dict[str, StatusInstance]:
    """The status instances by id, from configuration or the defaults."""
    return {
        str(entry["id"]): StatusInstance(str(entry["id"]), str(entry["issuer"]))
        for entry in configured or DEFAULT_STATUSES
    }


def holder_instances(configured) -> set[str]:
    """The holder instance ids, from configuration or the defaults."""
    return {str(entry["id"]) for entry in configured or DEFAULT_HOLDERS}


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
