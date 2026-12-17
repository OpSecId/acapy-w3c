"""The implementation, as the W3C test suites are told about it.

``build`` returns the dashboard's endpoints, the instances' DIDs and, for
each suite, the implementation entry and a ``localConfig.cjs`` to run it
against this dashboard. The entries take the same shape as those of
w3c/vc-test-suite-implementations: ``issuers``, ``verifiers``,
``vpVerifiers``, ``status`` and ``workflows``, each with an ``endpoint``
and ``tags`` that select the tests.
"""

import json

from aiohttp import web

from ..specs.vcalm.v1_0 import http
from ..specs.vcalm.v1_0.instances import (
    issuer_instances,
    signer_for,
    status_instances,
)
from ..specs.vcalm.v1_0.workflows import interactions

SUITES = (
    ("vc-data-model-2.0", "Verifiable Credentials Data Model v2.0"),
    ("vc-di-eddsa", "Data Integrity EdDSA Cryptosuites"),
    ("vc-bitstring-status-list", "Bitstring Status List"),
    ("vcalm", "Verifiable Credential API for Lifecycle Management"),
)
REPOSITORY = "https://github.com/w3c/{}-test-suite"
SETTINGS = {
    "vc-data-model-2.0": {},
    "vc-di-eddsa": {"enableInteropTests": True},
    "vc-bitstring-status-list": {"enableInteropTests": True},
}
SECRET_ENV = "ACAPY_W3C_CLIENT_SECRET"
# Suites whose requests carry no Authorization header (they post with their
# own HTTP client, not the implementation library's): they are pointed at
# the plugin's public endpoints, which serve the same instances and records
UNAUTHENTICATED = {
    "vc-data-model-2.0": (
        "This suite sends no credentials with its requests, so it runs against "
        "the plugin's public endpoints, which serve the same instances."
    ),
}


def plain(issuers, suite: str | None = None) -> list:
    """Issuers without status entries, with one cryptosuite (``suite`` if named)."""
    return [
        issuer
        for issuer in issuers
        if not issuer.status_service
        and len(issuer.cryptosuites) == 1
        and (suite is None or issuer.cryptosuites[0] == suite)
    ]


def entries(base: str, dids: dict, config) -> dict:
    """Each suite's implementation entry (without ``name``)."""
    issuers = list(issuer_instances(config.issuers).values())
    verifier = f"{base}/verifiers/default"

    def issuer_entry(instance, tags, path="/credentials/issue", **extra):
        return {
            "id": dids[instance.id],
            "endpoint": f"{base}/issuers/{instance.id}{path}",
            **extra,
            "tags": tags,
        }

    suites = {}
    first = plain(issuers, "eddsa-rdfc-2022")[:1] or plain(issuers)[:1]
    suites["vc-data-model-2.0"] = {
        "issuers": [issuer_entry(i, ["vc2.0"]) for i in first],
        "verifiers": [
            {
                "id": verifier,
                "endpoint": f"{verifier}/credentials/verify",
                "tags": ["vc2.0"],
            }
        ],
        "vpVerifiers": [
            {
                "id": verifier,
                "endpoint": f"{verifier}/presentations/verify",
                "tags": ["vc2.0"],
            }
        ],
    }
    eddsa = []
    for suite in ("eddsa-rdfc-2022", "eddsa-jcs-2022"):
        eddsa += [
            issuer_entry(i, [suite], supports={"vc": ["2.0"]})
            for i in plain(issuers, suite)[:1]
        ]
    suites["vc-di-eddsa"] = {
        "issuers": eddsa,
        "verifiers": [
            {
                "id": verifier,
                "endpoint": f"{verifier}/credentials/verify",
                "supports": {"vc": ["2.0"]},
                "tags": ["eddsa-rdfc-2022", "eddsa-jcs-2022"],
            }
        ],
    }
    with_status = [i for i in issuers if i.status_service]
    suites["vc-bitstring-status-list"] = {
        "issuers": [issuer_entry(i, ["BitstringStatusList"]) for i in with_status],
        "verifiers": [
            {
                "id": verifier,
                "endpoint": f"{verifier}/credentials/verify",
                "tags": ["BitstringStatusList"],
            }
        ],
    }
    vcalm_issuers = [issuer_entry(i, ["VCALM"], path="") for i in with_status[:1]]
    vcalm_issuers += [
        issuer_entry(i, ["VCALM", "multiProofs"], path="")
        for i in issuers
        if len(i.cryptosuites) > 1
    ][:1]
    statuses = []
    for status in status_instances(config.statuses).values():
        owner = next((i for i in issuers if i.status_service == status.id), None)
        entry = {"endpoint": f"{base}/statuses/{status.id}", "tags": ["VCALM"]}
        if owner is not None and owner.index_allocator:
            entry["options"] = {"indexAllocator": owner.index_allocator}
        statuses.append(entry)
    suites["vcalm"] = {
        "issuers": vcalm_issuers,
        "verifiers": [{"endpoint": verifier, "tags": ["VCALM"]}],
        "status": statuses,
        "workflows": [
            {
                "endpoint": base,
                "tags": ["VCALM"],
                "encryptionStep": {"acceptedEncryption": {"required": True}},
            }
        ],
    }
    return suites


def oauth2_entry(base: str, config) -> dict | None:
    """The ``oauth2`` block of every suite, when the dashboard can issue tokens.

    The client secret is never shown: ``clientSecret`` names the environment
    variable the suite reads it from.
    """
    clients = (config.oauth2 or {}).get("clients") or []
    if not clients:
        return None
    return {
        "clientId": clients[0].get("client_id"),
        "clientSecret": SECRET_ENV,
        "tokenAudience": f"{base}/",
        "tokenEndpoint": f"{base}/oauth2/token",
    }


def local_config(name: str, suite: str, entry: dict) -> str:
    """A ``localConfig.cjs`` running ``suite`` against this implementation."""
    body = {"implementations": [{"name": name, "implementation": name, **entry}]}
    if suite in SETTINGS:
        body = {"settings": SETTINGS[suite], **body}
    text = json.dumps(body, indent=2)
    return (
        f"// {name}: {suite} test suite\n"
        "// Copy to the suite's root as localConfig.cjs, then: npm test\n"
        f"module.exports = {text};\n"
    )


async def latest_interaction(request: web.Request) -> str | None:
    """The newest interaction URL, for the VCALM suite's ``interactionUrl``."""
    found = [
        record
        for record in await http.store(request).find(interactions.INTERACTIONS)
        if "id" in record
    ]
    if not found:
        return None
    newest = max(found, key=lambda record: record.get("created", 0))
    return interactions.interaction_url(request, newest["id"])


async def build(request: web.Request) -> dict:
    """The implementation's endpoints, DIDs and suite configurations."""
    config = http.config(request)
    base = config.public_url
    store = http.store(request)
    name = str((config.dashboard or {}).get("implementation") or "acapy-w3c")
    dids = {}
    for instance in issuer_instances(config.issuers).values():
        dids[instance.id], _ = await signer_for(store, instance)
    suites = entries(base, dids, config)
    oauth2 = oauth2_entry(base, config)
    if oauth2:
        # The suites' shared implementation library sends a Bearer token to
        # every endpoint of an implementation with an oauth2 block
        suites = {name: {"oauth2": oauth2, **entry} for name, entry in suites.items()}
    plugin = config.server_url
    plugin_suites = entries(plugin, dids, config)
    for suite in UNAUTHENTICATED:
        suites[suite] = plugin_suites[suite]
    interaction = await latest_interaction(request)
    if interaction:
        suites["vcalm"]["workflows"][0]["interactionUrl"] = interaction
    return {
        "name": name,
        "baseUrl": base,
        "issuers": dids,
        "oauth2": oauth2,
        "suites": [
            {
                "id": suite,
                "title": title,
                "repository": REPOSITORY.format(suite),
                "baseUrl": plugin if suite in UNAUTHENTICATED else base,
                "note": UNAUTHENTICATED.get(suite),
                "implementation": {"name": name, **suites[suite]},
                "localConfig": local_config(name, suite, suites[suite]),
            }
            for suite, title in SUITES
        ],
    }
