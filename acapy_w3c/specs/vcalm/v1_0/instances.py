"""Issuer instances.

Spec: VCALM v1.0, 2.3 Instances: "it is the instance that is configured to
know which cryptographic key to use for issuance, whether or not a status
list is involved, the type of credential to issue, the credential format,
and what additional options are possible on the endpoint."
https://www.w3.org/TR/vcalm/#instances

Instances come from the plugin configuration (``issuers``), with defaults.
Each has its own Ed25519 key, kept in Askar, and issues as the did:key DID of
that key.
"""

from dataclasses import dataclass

from ....common.store import Store
from ...vc_data_integrity.v1_0.algorithms import CRYPTOSUITES
from ...vc_di_eddsa.v1_0.common import Ed25519Signer, did_key

DEFAULT_ISSUERS = (
    {"id": "rdfc", "cryptosuites": ["eddsa-rdfc-2022"]},
    {"id": "jcs", "cryptosuites": ["eddsa-jcs-2022"]},
    {"id": "multi", "cryptosuites": ["eddsa-rdfc-2022", "eddsa-jcs-2022"]},
)


@dataclass(frozen=True)
class IssuerInstance:
    """A configured issuer instance."""

    id: str
    cryptosuites: tuple[str, ...]


def issuer_instances(configured) -> dict[str, IssuerInstance]:
    """The issuer instances by id, from configuration or the defaults."""
    instances = {}
    for entry in configured or DEFAULT_ISSUERS:
        suites = tuple(entry.get("cryptosuites") or ("eddsa-rdfc-2022",))
        unknown = [s for s in suites if s not in CRYPTOSUITES]
        if unknown:
            raise ValueError(f"issuer {entry.get('id')}: unknown cryptosuites {unknown}")
        instances[str(entry["id"])] = IssuerInstance(str(entry["id"]), suites)
    return instances


async def signer_for(store: Store, instance_id: str) -> tuple[str, Ed25519Signer]:
    """The instance's issuer DID and a signer for its verification method."""
    key = await store.ed25519_key(f"issuer:{instance_id}")
    did, verification_method = did_key(key)
    return did, Ed25519Signer(key, verification_method)
