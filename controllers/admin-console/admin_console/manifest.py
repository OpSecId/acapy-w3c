"""The implementation, as the W3C test suites are told about it.

``build`` returns the agent's endpoints, its issuer DIDs and, for each
suite, the implementation entry and a ``localConfig.cjs`` to run it. The
entries take the shape of those of w3c/vc-test-suite-implementations:
``issuers``, ``verifiers``, ``vpVerifiers``, ``status`` and ``workflows``,
each with an ``endpoint`` and ``tags`` that select the tests.

The suites call the agent's public server directly; only the VCALM suite's
``interactionUrl`` is the console's. Instances come from the index of the
agent's identifiers: issuers (with the status entries they add) and status
instances.
"""

import json

from . import context
from .coordinator import interaction_url
from .index import IDENTIFIERS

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
# own HTTP client, not the implementation library's)
UNAUTHENTICATED = {
    "vc-data-model-2.0": (
        "This suite sends no credentials with its requests, so the agent must "
        "not require a token for these endpoints."
    ),
}


def plain(issuers: list, suite: str | None = None) -> list:
    """Issuers without status entries, with one cryptosuite (``suite`` if named)."""
    return [
        issuer
        for issuer in issuers
        if not issuer.get("status")
        and len(issuer.get("cryptosuites") or []) == 1
        and (suite is None or issuer["cryptosuites"][0] == suite)
    ]


def entries(base: str, issuers: list, statuses: list, settings) -> dict:
    """Each suite's implementation entry (without ``name``)."""
    verifier = f"{base}/verifiers/{settings.verifier}"

    def issuer_entry(issuer, tags, path="/credentials/issue", **extra):
        return {
            "id": issuer["id"],
            "endpoint": f"{base}/issuers/{issuer['instance']}{path}",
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
    with_status = [i for i in issuers if i.get("status")]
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
        if len(i.get("cryptosuites") or []) > 1
    ][:1]
    status_entries = []
    for status in statuses:
        entry = {"endpoint": f"{base}/statuses/{status['instance']}", "tags": ["VCALM"]}
        # The index-allocation context of the issuer whose entries it keeps
        owner = next(
            (i for i in with_status if i["status"].get("service") == status["instance"]),
            None,
        )
        if owner is not None and owner["status"].get("indexAllocator"):
            entry["options"] = {"indexAllocator": owner["status"]["indexAllocator"]}
        status_entries.append(entry)
    suites["vcalm"] = {
        "issuers": vcalm_issuers,
        "verifiers": [{"endpoint": verifier, "tags": ["VCALM"]}],
        "status": status_entries,
        "workflows": [
            {
                "endpoint": base,
                "tags": ["VCALM"],
                "encryptionStep": {"acceptedEncryption": {"required": True}},
            }
        ],
    }
    return suites


def oauth2_entry(base: str, settings) -> dict | None:
    """The ``oauth2`` block of the suites, when the agent has a client.

    The client secret is never shown: ``clientSecret`` names the environment
    variable the suite reads it from.
    """
    if not settings.client_id:
        return None
    return {
        "clientId": settings.client_id,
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


def build(request, public: bool = False) -> dict:
    """The implementation's endpoints, DIDs and suite configurations.

    The ``public`` view, for visitors without a session, describes the
    implementation only: it leaves out the OAuth 2.0 client and the VCALM
    suite's interaction URL, which comes from a live interaction record.
    """
    settings = context.settings(request)
    base = settings.agent_public_url
    name = settings.implementation
    tenant = context.index(request).tenant
    storage = context.storage(request)
    identifiers = storage.records(tenant, IDENTIFIERS)
    issuers = [entry for entry in identifiers if entry.get("role") == "issuer"]
    statuses = [entry for entry in identifiers if entry.get("role") == "status"]
    suites = entries(base, issuers, statuses, settings)
    oauth2 = None if public else oauth2_entry(base, settings)
    if oauth2:
        # The suites' shared implementation library sends a Bearer token to
        # every endpoint of an implementation with an oauth2 block
        suites = {
            suite: entry if suite in UNAUTHENTICATED else {"oauth2": oauth2, **entry}
            for suite, entry in suites.items()
        }
    interactions = [] if public else storage.interactions(tenant)
    if interactions:
        suites["vcalm"]["workflows"][0]["interactionUrl"] = interaction_url(
            request, interactions[0]["id"]
        )
    return {
        "name": name,
        "baseUrl": base,
        "console": settings.base_url,
        "issuers": {entry["instance"]: entry["id"] for entry in issuers},
        "oauth2": oauth2,
        "rootController": root.did if (root := context.agent(request).root) else None,
        "suites": [
            {
                "id": suite,
                "title": title,
                "repository": REPOSITORY.format(suite),
                "baseUrl": base,
                "note": UNAUTHENTICATED.get(suite),
                "implementation": {"name": name, **suites[suite]},
                "localConfig": local_config(name, suite, suites[suite]),
            }
            for suite, title in SUITES
        ],
    }
