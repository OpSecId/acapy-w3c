"""JSON-LD document loader and safe-mode processing shared by every spec.

JSON-LD processing itself uses pyld. The document loader serves the contexts
the specs use from local copies in ``contexts/`` and never fetches a context
over the network: an unknown URL fails with a loading error.

Each bundled file equals the context published at its URL (compared on
2026-12-11).

See VC Data Integrity 1.0:
- 2.4.1 Validating Contexts
  https://www.w3.org/TR/vc-data-integrity/#validating-contexts
- 5.14 Network Requests
  https://www.w3.org/TR/vc-data-integrity/#network-requests
"""

import copy
import json
import re
from functools import cache
from importlib import resources

from pyld import jsonld
from pyld.jsonld import JsonLdError

CREDENTIALS_V1 = "https://www.w3.org/2018/credentials/v1"
CREDENTIALS_V2 = "https://www.w3.org/ns/credentials/v2"
EXAMPLES_V2 = "https://www.w3.org/ns/credentials/examples/v2"
UNDEFINED_TERMS_V2 = "https://www.w3.org/ns/credentials/undefined-terms/v2"
DATA_INTEGRITY_V1 = "https://w3id.org/security/data-integrity/v1"
DATA_INTEGRITY_V2 = "https://w3id.org/security/data-integrity/v2"
MULTIKEY_V1 = "https://w3id.org/security/multikey/v1"
DID_V1 = "https://www.w3.org/ns/did/v1"
ED25519_2020_V1 = "https://w3id.org/security/suites/ed25519-2020/v1"
JWS_2020_V1 = "https://w3id.org/security/suites/jws-2020/v1"
BITSTRING_STATUS_LIST_V1 = "https://www.w3.org/ns/credentials/status/v1"
CID_V1 = "https://www.w3.org/ns/cid/v1"
ZCAP_V1 = "https://w3id.org/zcap/v1"

# Context URL -> bundled file in w3c_vc_implementation/common/contexts
CONTEXT_FILES = {
    CREDENTIALS_V1: "credentials-v1.jsonld",
    CREDENTIALS_V2: "credentials-v2.jsonld",
    EXAMPLES_V2: "credentials-examples-v2.jsonld",
    UNDEFINED_TERMS_V2: "credentials-undefined-terms-v2.jsonld",
    DATA_INTEGRITY_V1: "data-integrity-v1.jsonld",
    DATA_INTEGRITY_V2: "data-integrity-v2.jsonld",
    MULTIKEY_V1: "multikey-v1.jsonld",
    DID_V1: "did-v1.jsonld",
    ED25519_2020_V1: "ed25519-signature-2020-v1.jsonld",
    JWS_2020_V1: "jws-2020-v1.jsonld",
    BITSTRING_STATUS_LIST_V1: "vc-bitstring-status-list-v1.jsonld",
    CID_V1: "cid-v1.jsonld",
    # Compared with the published context on 2026-12-18
    ZCAP_V1: "zcap-v1.jsonld",
}


class SafeModeError(ValueError):
    """JSON-LD processing would lose or misread data (safe mode)."""


@cache
def _load(name: str) -> dict:
    text = resources.files(__package__).joinpath("contexts", name).read_text("utf-8")
    return json.loads(text)


def context_bytes(url: str) -> bytes | None:
    """The exact published bytes of a bundled context, or None."""
    name = CONTEXT_FILES.get(url)
    if name is None:
        return None
    return resources.files(__package__).joinpath("contexts", name).read_bytes()


def known_context(url: str) -> dict | None:
    """The bundled context document for a URL, or None if it is not bundled."""
    name = CONTEXT_FILES.get(url)
    if name is None:
        return None
    return copy.deepcopy(_load(name))


def document_loader(url: str, options: dict | None = None) -> dict:
    """Return the remote document for a known context URL.

    pyld calls this for every context URL it meets. Only bundled contexts
    load; any other URL raises a ``JsonLdError`` with the
    ``loading document failed`` code, without a network request.
    """
    document = known_context(url)
    if document is None:
        raise JsonLdError(
            f"Context {url!r} is not known to this implementation; "
            "contexts are never fetched over the network.",
            "jsonld.LoadDocumentError",
            {"url": url},
            code="loading document failed",
        )
    return {
        "contentType": "application/ld+json",
        "contextUrl": None,
        "documentUrl": url,
        "document": document,
    }


def options(**extra) -> dict:
    """Pyld options using the local document loader."""
    # pyld resolves relative IRIs against http://example.org/base/ unless
    # told otherwise; with no base they stay relative and safe mode sees them
    return {"documentLoader": document_loader, "base": None, **extra}


def expand(document: dict, *, safe: bool = True) -> list:
    """Expand a document with the local loader.

    In safe mode (the JSON-LD processing mode VC Data Integrity requires for
    RDF canonicalization), a term no context defines, or a relative ``@id``
    or ``@type`` IRI, raises ``SafeModeError`` instead of being dropped or
    left relative.
    """
    dropped: list = []
    expanded = jsonld.expand(
        document,
        options(),
        on_property_dropped=dropped.append if safe else jsonld.noop,
    )
    if safe:
        if dropped:
            names = ", ".join(sorted({str(name) for name in dropped}))
            raise SafeModeError(f"terms not defined by any context: {names}")
        _check_absolute(expanded)
    return expanded


def canonize(document: dict, *, safe: bool = True) -> str:
    """RDF Dataset Canonicalization (RDFC-1.0) of a document, as N-Quads."""
    expanded = expand(document, safe=safe)
    return jsonld.normalize(
        expanded,
        options(algorithm="URDNA2015", format="application/n-quads"),
    )


# An absolute IRI: a scheme, a colon, and no whitespace (RFC 3987); a blank
# node identifier also counts
ABSOLUTE_IRI = re.compile(r"(?:_:|[A-Za-z][A-Za-z0-9+.\-]*:)[^\s<>\"{}|\\^`]*")


def is_absolute_iri(iri) -> bool:
    """Whether a value is an absolute IRI or a blank node identifier."""
    return isinstance(iri, str) and ABSOLUTE_IRI.fullmatch(iri) is not None


def _absolute(iri) -> bool:
    return is_absolute_iri(iri)


def _check_absolute(node) -> None:
    """Raise SafeModeError for a relative ``@id`` or ``@type`` in expanded JSON-LD."""
    if isinstance(node, list):
        for item in node:
            _check_absolute(item)
        return
    if not isinstance(node, dict):
        return
    if "@value" in node:
        _require_absolute([node["@type"]] if "@type" in node else [], "@type")
        return
    _require_absolute([node["@id"]] if "@id" in node else [], "@id")
    _require_absolute(node.get("@type", []), "@type")
    for key, value in node.items():
        if key not in ("@id", "@type"):
            _check_absolute(value)


def _require_absolute(iris: list, keyword: str) -> None:
    for iri in iris:
        if not _absolute(iri):
            raise SafeModeError(f"relative {keyword} IRI: {iri!r}")
