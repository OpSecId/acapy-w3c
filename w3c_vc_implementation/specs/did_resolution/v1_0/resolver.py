"""The DID resolver: the resolve function and its algorithm.

Spec: 4. DID Resolution
https://www.w3.org/TR/did-resolution/#resolving
"""

import logging
import re

from acapy_agent.core.profile import Profile

from . import models
from .methods import MethodError, jwk, key, web, webvh
from .models import DidResolutionMetadata, ResolutionOptions, ResolutionResult

LOGGER = logging.getLogger(__name__)

# The did rule of the DID Syntax (DID v1.1, 3.1 DID Syntax)
DID_PATTERN = re.compile(
    r"^did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*"
    r"(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+$"
)

# Datetime format (DID Resolution 3.1): an XML datetime value, in UTC
# without sub-second precision, for example 2020-12-20T19:17:47Z
DATETIME_PATTERN = re.compile(
    r"^-?(?:[1-9][0-9]{3,}|0[0-9]{3})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$"
)

# DID method drivers, by method name
METHODS = {
    key.METHOD: key,
    jwk.METHOD: jwk,
    web.METHOD: web,
    webvh.METHOD: webvh,
}

# Media types of the DID document representations this resolver returns,
# preferred first. application/did is the DID v1.1 media type.
DID_DOCUMENT_MEDIA_TYPES = ["application/did", "application/did+ld+json"]


async def resolve(
    did: str,
    resolution_options: ResolutionOptions,
    *,
    profile: Profile | None = None,
) -> ResolutionResult:
    """Resolve a DID to a DID document, with its metadata.

    The profile gives DID method drivers access to ACA-Py storage (Askar),
    for example the did:webvh fetch cache.

    Implements the DID Resolution Algorithm.
    Spec: 4.4 DID Resolution Algorithm
    https://www.w3.org/TR/did-resolution/#resolving-algorithm
    """
    try:
        return await resolving_algorithm(did, resolution_options, profile)
    except Exception:
        # 4.4 (6): unexpected errors return INTERNAL_ERROR
        LOGGER.exception("Unexpected error resolving %s", did)
        return ResolutionResult.failure(
            models.INTERNAL_ERROR, "unexpected error during DID resolution"
        )


async def resolving_algorithm(
    did: str, resolution_options: ResolutionOptions, profile: Profile | None = None
) -> ResolutionResult:
    """The steps of the DID Resolution Algorithm (4.4)."""
    # 4.4 (1): the input DID conforms to the did rule of the DID Syntax
    if not isinstance(did, str) or not DID_PATTERN.match(did):
        return ResolutionResult.failure(
            models.INVALID_DID, f"{did!r} does not conform to the DID Syntax"
        )

    # 4.4 (2): the DID method is supported
    method_name = did.split(":", 2)[1]
    method = METHODS.get(method_name)
    if method is None:
        return ResolutionResult.failure(
            models.METHOD_NOT_SUPPORTED, f"DID method {method_name!r} is not supported"
        )

    # 4.4 (3): the resolution options are supported
    unsupported = sorted(resolution_options.names() - method.SUPPORTED_OPTIONS)
    if unsupported:
        return ResolutionResult.failure(
            models.FEATURE_NOT_SUPPORTED,
            f"resolution options not supported for did:{method_name}: "
            + ", ".join(unsupported),
        )

    # 4.4 (4): the resolution options are valid
    problem = invalid_options(resolution_options)
    if problem:
        return ResolutionResult.failure(models.INVALID_OPTIONS, problem)

    content_type = select_representation(resolution_options.accept)
    if content_type is None:
        return ResolutionResult.failure(
            models.REPRESENTATION_NOT_SUPPORTED,
            f"no supported DID document representation in {resolution_options.accept!r}"
            f"; supported: {', '.join(DID_DOCUMENT_MEDIA_TYPES)}",
        )

    # Obtain the DID document with the DID method's Resolve (Read) operation.
    # A driver reports "does not exist" as NOT_FOUND and a deactivated DID in
    # the DID document metadata.
    try:
        result = await method.resolve(did, resolution_options, profile=profile)
    except MethodError as error:
        return ResolutionResult.failure(error.name, error.detail)

    if result.did_document_metadata.deactivated:
        return ResolutionResult(
            did_resolution_metadata=DidResolutionMetadata(),
            did_document=None,
            did_document_metadata=result.did_document_metadata,
        )

    # 4.4 (5): the output DID document is in a conformant representation,
    # named by contentType
    return ResolutionResult(
        did_resolution_metadata=DidResolutionMetadata(content_type=content_type),
        did_document=result.did_document,
        did_document_metadata=result.did_document_metadata,
    )


def invalid_options(resolution_options: ResolutionOptions) -> str | None:
    """Return why the resolution options are not valid, or None.

    Spec: 3. DID Parameters (versionId, versionTime), 3.1 Datetime and
    the Versioning security considerations.
    """
    options = resolution_options
    if options.version_id is not None and options.version_time is not None:
        return "versionId and versionTime are mutually exclusive"
    if options.version_time is not None and not DATETIME_PATTERN.match(
        options.version_time
    ):
        return (
            f"versionTime {options.version_time!r} is not a datetime in UTC "
            "without sub-second precision, such as 2020-12-20T19:17:47Z"
        )
    if options.accept is not None and not options.accept.strip():
        return "accept is empty"
    if options.no_cache is not None and options.no_cache not in ("true", "false"):
        return f'noCache {options.no_cache!r} is not "true" or "false"'
    return None


def select_representation(accept: str | None) -> str | None:
    """Pick the DID document media type for the accept resolution option.

    The value is an Accept header value (RFC 9110, 12.5.1). Returns the
    preferred supported media type, the default when accept is absent, or
    None when accept names no supported media type.
    """
    if accept is None:
        return DID_DOCUMENT_MEDIA_TYPES[0]
    for media_range in parse_accept(accept):
        if media_range in DID_DOCUMENT_MEDIA_TYPES:
            return media_range
        if media_range in ("*/*", "application/*"):
            return DID_DOCUMENT_MEDIA_TYPES[0]
    return None


def parse_accept(value: str) -> list[str]:
    """Parse an Accept header value into its media ranges, most preferred first.

    Ranges with q=0 are left out. Parameters other than q are ignored.
    """
    ranges = []
    for position, item in enumerate(value.split(",")):
        parts = [p.strip() for p in item.split(";")]
        media_range = parts[0].lower()
        if not media_range:
            continue
        weight = 1.0
        for param in parts[1:]:
            name, _, param_value = param.partition("=")
            if name.strip().lower() == "q":
                try:
                    weight = float(param_value)
                except ValueError:
                    weight = 0.0
        if weight > 0:
            ranges.append((-weight, position, media_range))
    return [media_range for _, _, media_range in sorted(ranges)]
