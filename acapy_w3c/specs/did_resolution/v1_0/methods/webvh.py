"""Driver for the did:webvh method, using didwebvh-py.

Method spec: The did:webvh DID Method, https://identity.foundation/didwebvh/

didwebvh-py (``did-webvh`` on PyPI) reads the DID log, verifies every entry
and returns the requested version. This driver gives it the log and witness
files through ``FetchCache`` (Askar), so repeated resolutions of a DID do not
fetch them again, and maps its results and errors to DID Resolution.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone

from acapy_agent.core.profile import Profile
from did_webvh.const import HISTORY_FILENAME, WITNESS_FILENAME
from did_webvh.core.did_url import DIDUrl
from did_webvh.core.file_utils import AsyncTextReadError, read_str
from did_webvh.core.resolver import DidResolver, HistoryResolver, ResolutionError
from did_webvh.history import did_base_url
from did_webvh.resolver import extend_document_services
from did_webvh.verify import WebvhVerifier

from .. import models
from ..models import DidDocumentMetadata, ResolutionOptions, ResolutionResult
from . import MethodError
from .webvh_cache import FetchCache, FetchError

METHOD = "webvh"

# versionNumber is a did:webvh DID parameter. noCache is accepted, but
# "true" is refused: see resolve().
SUPPORTED_OPTIONS = {"accept", "versionId", "versionTime", "versionNumber", "noCache"}

# The did:webvh default for the ttl parameter (seconds)
DEFAULT_TTL = 3600


class CachedHistoryResolver(HistoryResolver):
    """didwebvh-py history source that reads the DID's files through the cache."""

    def __init__(self, cache: FetchCache):
        """Read files with the given cache."""
        self.cache = cache

    def resolve_entry_log(self, document_id: str | None):
        """The DID log (did.jsonl)."""
        return self._read(did_base_url(document_id) + HISTORY_FILENAME)

    def resolve_witness_log(self, document_id: str | None):
        """The witness file (did-witness.json)."""
        return self._read(did_base_url(document_id) + WITNESS_FILENAME)

    @asynccontextmanager
    async def _read(self, url: str):
        try:
            text = await self.cache.get(url)
        except FetchError as error:
            # didwebvh-py reports AsyncTextReadError as a missing log
            raise AsyncTextReadError(str(error), status=error.status) from error
        async with read_str(text) as reader:
            yield reader


async def resolve(
    did: str,
    resolution_options: ResolutionOptions,
    *,
    profile: Profile | None = None,
) -> ResolutionResult:
    """Read a did:webvh DID: verify its log and return the requested version.

    Spec: did:webvh, Read (Resolve)
    https://identity.foundation/didwebvh/#read-resolve
    """
    if resolution_options.no_cache == "true":
        # DID Resolution "Caching": a resolver that denies resolution without
        # caching MUST respond with FEATURE_NOT_SUPPORTED
        raise MethodError(
            models.FEATURE_NOT_SUPPORTED,
            "noCache=true is not supported: did:webvh files are served from a cache",
        )
    try:
        DIDUrl.decode(did)
    except ValueError as error:
        raise MethodError(models.INVALID_DID, f"invalid did:webvh DID: {error}")

    version_number = (resolution_options.model_extra or {}).get("versionNumber")
    if version_number is not None and not (
        str(version_number).isdigit() and int(version_number) > 0
    ):
        raise MethodError(
            models.INVALID_OPTIONS,
            f"versionNumber {version_number!r} is not a positive integer",
        )

    cache = FetchCache(profile)
    try:
        state, metadata = await DidResolver(WebvhVerifier()).resolve_state(
            did,
            CachedHistoryResolver(cache),
            version_id=resolution_options.version_id,
            version_number=version_number,
            version_time=resolution_options.version_time,
        )
    except AsyncTextReadError as error:
        raise MethodError(models.NOT_FOUND, f"DID log not available: {error}")
    except ResolutionError as error:
        raise method_error(error) from error

    if state.document_id != did:
        raise MethodError(
            models.INVALID_DID,
            f"the DID log is for {state.document_id}, not for {did}",
        )

    # Keep the log for the DID's ttl, capped by cache_max_ttl
    await cache.set_ttl(did_base_url(did) + HISTORY_FILENAME, ttl_of(state.params))

    document = dict(state.document)
    extend_document_services(document, did_base_url(did, files=True))
    return ResolutionResult(
        did_document=document,
        did_document_metadata=DidDocumentMetadata.model_validate(
            document_metadata(metadata.serialize())
        ),
    )


def document_metadata(serialized: dict) -> dict:
    """The DID document metadata, in DID Resolution's terms.

    Datetimes are UTC without sub-second precision (DID Resolution 3.1), and
    properties without a value are left out.
    """
    metadata = {}
    for name, value in serialized.items():
        if value is None:
            continue
        if name in ("created", "updated", "versionTime"):
            value = datetime_value(value)
        metadata[name] = value
    return metadata


def datetime_value(value: str) -> str:
    """A datetime in UTC without sub-second precision, such as 2024-01-01T00:00:00Z."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (
        parsed.astimezone(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def ttl_of(params: dict) -> int:
    """The DID's ttl parameter in seconds, or the method's default."""
    try:
        return int(params.get("ttl", DEFAULT_TTL))
    except (TypeError, ValueError):
        return DEFAULT_TTL


def method_error(error: ResolutionError) -> MethodError:
    """Map a didwebvh-py resolution error to a DID Resolution error."""
    details = error.problem_details
    if isinstance(details, list):
        details = details[0] if details else None
    detail = None
    if details is not None:
        detail = details.detail or details.title
    problem_type = getattr(details, "type", None)
    if error.error == "invalidDid":
        return MethodError(models.INVALID_DID, detail or "invalid did:webvh DID log")
    if error.error == "notFound":
        if problem_type == "#invalid-resolution-parameter":
            return MethodError(models.INVALID_OPTIONS, detail or "invalid option")
        return MethodError(models.NOT_FOUND, detail or "DID or version not found")
    return MethodError(models.INTERNAL_ERROR, detail or error.error)
