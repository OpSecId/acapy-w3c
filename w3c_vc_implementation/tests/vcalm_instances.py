"""VCALM instances for the tests: what the plugin created by default before
instances moved to the wallet (the README's example request)."""

from aiohttp import web

from w3c_vc_implementation.common.server import PROFILE_KEY
from w3c_vc_implementation.common.store import MemoryBackend, Store
from w3c_vc_implementation.specs.vcalm.v1_0 import instances
from w3c_vc_implementation.specs.vcalm.v1_0.http import STORE_KEY

INDEX_ALLOCATOR = "urn:uuid:5f0c8a3e-7d2b-4c61-9a4e-2b8f1d6c3e70"
INSTANCES = [
    {"type": "issuer", "id": "rdfc", "cryptosuites": ["eddsa-rdfc-2022"]},
    {"type": "issuer", "id": "jcs", "cryptosuites": ["eddsa-jcs-2022"]},
    {
        "type": "issuer",
        "id": "multi",
        "cryptosuites": ["eddsa-rdfc-2022", "eddsa-jcs-2022"],
    },
    {
        "type": "issuer",
        "id": "ecdsa-rdfc-p256",
        "cryptosuites": ["ecdsa-rdfc-2019"],
        "keyType": "P-256",
    },
    {
        "type": "issuer",
        "id": "ecdsa-rdfc-p384",
        "cryptosuites": ["ecdsa-rdfc-2019"],
        "keyType": "P-384",
    },
    {
        "type": "issuer",
        "id": "ecdsa-jcs-p256",
        "cryptosuites": ["ecdsa-jcs-2019"],
        "keyType": "P-256",
    },
    {
        "type": "issuer",
        "id": "ecdsa-jcs-p384",
        "cryptosuites": ["ecdsa-jcs-2019"],
        "keyType": "P-384",
    },
    {
        "type": "issuer",
        "id": "ecdsa-sd",
        "cryptosuites": ["ecdsa-sd-2023"],
        "keyType": "P-256",
    },
    {"type": "issuer", "id": "ed25519-2020", "cryptosuites": ["Ed25519Signature2020"]},
    {
        "type": "issuer",
        "id": "status",
        "cryptosuites": ["eddsa-rdfc-2022"],
        "status": {
            "service": "default",
            "statusPurposes": ["revocation"],
            "indexAllocator": INDEX_ALLOCATOR,
        },
    },
    {"type": "status", "id": "default", "issuer": "status"},
    {"type": "holder", "id": "default"},
    {"type": "verifier", "id": "default"},
    {"type": "workflows", "issuer": "rdfc"},
]


async def provision(app: web.Application, entries=None) -> Store:
    """Create the instances in the app's store (before the app starts)."""
    memory = app.get(STORE_KEY)
    if memory is None:
        memory = app[STORE_KEY] = MemoryBackend()
    store = Store(app.get(PROFILE_KEY), memory)
    await instances.create(store, entries if entries is not None else INSTANCES)
    return store
