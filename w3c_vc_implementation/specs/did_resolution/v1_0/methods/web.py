"""Driver for the did:web method.

Method spec: did:web Method Specification,
https://w3c-ccg.github.io/did-method-web/

Reading a did:web DID turns it into an HTTPS URL, fetches ``did.json`` from
it and checks that the document's ``id`` is the DID. The fetch goes through
the ``FetchCache`` (Askar) that did:webvh uses, so repeated resolutions of a
DID reuse one fetch. did:web has no ttl parameter, so a fetched document is
kept for ``cache_max_ttl`` and a failed fetch for ``cache_negative_ttl``.
"""

import ipaddress
import json
import re

from acapy_agent.core.profile import Profile

from .. import models
from ..models import DidDocumentMetadata, ResolutionOptions, ResolutionResult
from . import MethodError
from .webvh_cache import FetchCache, FetchError

METHOD = "web"

# did:web has no versions (Update replaces did.json in place) and the method
# spec defines no resolution options, so only the representation can be
# chosen.
SUPPORTED_OPTIONS = {"accept"}

PREFIX = "did:web:"

# A host name label (RFC 1123 2.1): letters, digits and hyphens, at most 63
# characters, not starting or ending with a hyphen
LABEL_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

# The percent-encoded colon between the host and the port
PORT_SEPARATOR = re.compile(r"%3a", re.IGNORECASE)


async def resolve(
    did: str,
    resolution_options: ResolutionOptions,
    *,
    profile: Profile | None = None,
) -> ResolutionResult:
    """Read a did:web DID: fetch its did.json and check its id.

    Spec: Read (Resolve)
    https://w3c-ccg.github.io/did-method-web/#read-resolve
    """
    url = document_url(did)
    try:
        text = await FetchCache(profile).get(url)
    except FetchError as error:
        # As for did:webvh: a missing did.json (HTTP 404) and an unreachable
        # host both mean the DID document cannot be found
        raise MethodError(models.NOT_FOUND, f"DID document not available: {error}")

    try:
        document = json.loads(text)
    except ValueError as error:
        raise MethodError(
            models.INVALID_DID_DOCUMENT, f"{url} is not JSON: {error}"
        ) from error
    if not isinstance(document, dict):
        raise MethodError(models.INVALID_DID_DOCUMENT, f"{url} is not a JSON object")

    # Read, last step: "Verify that the ID of the resolved DID document
    # matches the Web DID being resolved." A document whose id is another DID
    # is not a conformant DID document for this DID (DID Core: the id of a
    # DID document is the DID it describes), so this is INVALID_DID_DOCUMENT
    # ("The DID document was malformed"). The DID itself is well formed, so
    # INVALID_DID would blame the input.
    if document.get("id") != did:
        raise MethodError(
            models.INVALID_DID_DOCUMENT,
            f"the DID document at {url} has id {document.get('id')!r}, not {did}",
        )

    return ResolutionResult(
        did_document=document,
        did_document_metadata=DidDocumentMetadata(),
    )


def document_url(did: str) -> str:
    """The HTTPS URL of a did:web DID's document.

    Spec: Read (Resolve), steps 1-5
    https://w3c-ccg.github.io/did-method-web/#read-resolve
    """
    if not did.startswith(PREFIX):
        raise invalid_did(f"{did} is not a did:web DID")
    # 1. Replace ":" with "/" in the method specific identifier
    domain, *path = did[len(PREFIX) :].split(":")
    # 2. If the domain contains a port percent decode the colon
    host, port = split_port(domain)
    check_host(host)
    for segment in path:
        # An empty, "." or ".." segment would name another path than the DID
        if segment in ("", ".", ".."):
            raise invalid_did(f"{did} has an empty, '.' or '..' path segment")
    # 3. Prepend https://
    url = f"https://{host}" + (f":{port}" if port is not None else "")
    # 4. If no path has been specified, append /.well-known
    # 5. Append /did.json
    url += "/" + "/".join(path or [".well-known"]) + "/did.json"
    return url


def split_port(domain: str) -> tuple[str, int | None]:
    """Split a domain into the host and its percent-encoded port, if any.

    Spec: "A port MAY be included and the colon MUST be percent encoded"
    """
    parts = PORT_SEPARATOR.split(domain)
    if len(parts) == 1:
        return domain, None
    if len(parts) != 2 or not parts[1].isascii() or not parts[1].isdigit():
        raise invalid_did(f"{domain!r} does not have a valid port")
    port = int(parts[1])
    if not 0 < port < 65536:
        raise invalid_did(f"port {port} is out of range")
    return parts[0], port


def check_host(host: str):
    """Check that the host is a domain name, not an IP address.

    Spec: "a fully qualified domain name ... The formal rules describing
    valid domain name syntax are described in [[RFC1035]], [[RFC1123]], and
    [[RFC2181]]" and "it MUST NOT include IP addresses".
    """
    labels = host.split(".")
    if len(host) > 253 or not all(LABEL_PATTERN.match(label) for label in labels):
        raise invalid_did(f"{host!r} is not a valid domain name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise invalid_did(f"{host} is an IP address, not a domain name")
    if labels[-1].isdigit():
        # RFC 1123 2.1: the top-level label is not all-numeric, which also
        # keeps out IPv4 forms such as 127.1
        raise invalid_did(f"{host!r} is not a valid domain name")


def invalid_did(detail: str) -> MethodError:
    """An invalid did:web DID, as INVALID_DID."""
    return MethodError(models.INVALID_DID, detail)
