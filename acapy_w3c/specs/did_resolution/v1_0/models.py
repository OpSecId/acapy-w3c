"""Data models for DID resolution.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from typing import Any

from pydantic import Field

from ....common.models import SpecModel

ERROR_TYPE_BASE = "https://www.w3.org/ns/did#"

# 8. Errors: https://www.w3.org/TR/did-resolution/#errors
INVALID_DID = "INVALID_DID"
INVALID_DID_DOCUMENT = "INVALID_DID_DOCUMENT"
NOT_FOUND = "NOT_FOUND"
REPRESENTATION_NOT_SUPPORTED = "REPRESENTATION_NOT_SUPPORTED"
INVALID_DID_URL = "INVALID_DID_URL"
METHOD_NOT_SUPPORTED = "METHOD_NOT_SUPPORTED"
INVALID_OPTIONS = "INVALID_OPTIONS"
INTERNAL_ERROR = "INTERNAL_ERROR"
FEATURE_NOT_SUPPORTED = "FEATURE_NOT_SUPPORTED"

ERROR_TITLES = {
    INVALID_DID: "Invalid DID",
    INVALID_DID_DOCUMENT: "Invalid DID document",
    NOT_FOUND: "DID not found",
    REPRESENTATION_NOT_SUPPORTED: "Representation not supported",
    INVALID_DID_URL: "Invalid DID URL",
    METHOD_NOT_SUPPORTED: "DID method not supported",
    INVALID_OPTIONS: "Invalid resolution options",
    INTERNAL_ERROR: "Internal error",
    FEATURE_NOT_SUPPORTED: "Feature not supported",
}


class ResolutionOptions(SpecModel):
    """DID resolution options.

    Options this model does not name are kept as extra fields, so the
    resolver can report them as not supported (4.4 (3)).

    Spec: 4.1 DID Resolution Options
    https://www.w3.org/TR/did-resolution/#did-resolution-options
    """

    accept: str | None = None
    version_id: str | None = None
    version_time: str | None = None
    # Security Considerations, Caching: "true" or "false"
    no_cache: str | None = None

    def names(self) -> set[str]:
        """The spec names of the options that were given."""
        return set(self.model_dump(by_alias=True, exclude_unset=True))


class ResolutionError(SpecModel):
    """An error returned in DID resolution metadata, as an RFC 9457 object.

    Spec: 8. Errors
    https://www.w3.org/TR/did-resolution/#errors
    """

    type: str
    title: str | None = None
    detail: str | None = None

    @classmethod
    def of(cls, name: str, detail: str | None = None) -> "ResolutionError":
        """Build the error with the given name from section 8."""
        # 8 (2): the type value of the error object MUST be a URL
        return cls(type=ERROR_TYPE_BASE + name, title=ERROR_TITLES[name], detail=detail)

    @property
    def name(self) -> str:
        """The error's name, such as ``NOT_FOUND``."""
        return self.type.removeprefix(ERROR_TYPE_BASE)


class DidResolutionMetadata(SpecModel):
    """DID resolution metadata.

    Spec: 4.2 DID Resolution Metadata
    https://www.w3.org/TR/did-resolution/#did-resolution-metadata
    """

    content_type: str | None = None
    error: ResolutionError | None = None


class DidDocumentMetadata(SpecModel):
    """DID document metadata.

    Spec: 4.3 DID Document Metadata
    https://www.w3.org/TR/did-resolution/#did-document-metadata
    """

    created: str | None = None
    updated: str | None = None
    deactivated: bool | None = None
    next_update: str | None = None
    version_id: str | None = None
    next_version_id: str | None = None
    equivalent_id: list[str] | None = None
    canonical_id: str | None = None


class ResolutionResult(SpecModel):
    """The DID resolution result.

    Spec: 7. DID Resolution Result
    https://www.w3.org/TR/did-resolution/#did-resolution-result
    """

    did_document: dict[str, Any] | None = None
    did_resolution_metadata: DidResolutionMetadata = Field(
        default_factory=DidResolutionMetadata
    )
    did_document_metadata: DidDocumentMetadata = Field(
        default_factory=DidDocumentMetadata
    )

    @classmethod
    def failure(cls, name: str, detail: str | None = None) -> "ResolutionResult":
        """The result of a failed resolution.

        4 (5): the metadata contains an error property; 4 (8): no DID
        document; 4 (10): empty DID document metadata.
        """
        return cls(
            did_resolution_metadata=DidResolutionMetadata(
                error=ResolutionError.of(name, detail)
            ),
        )

    @property
    def error(self) -> ResolutionError | None:
        """The error in the DID resolution metadata, if any."""
        return self.did_resolution_metadata.error

    def to_json(self) -> dict[str, Any]:
        """Serialize as the spec's JSON.

        Absent metadata properties are left out, and ``didDocument`` is always
        present (``null`` on failure).
        """
        return {
            "didDocument": self.did_document,
            "didResolutionMetadata": self.did_resolution_metadata.model_dump(
                by_alias=True, exclude_none=True
            ),
            "didDocumentMetadata": self.did_document_metadata.model_dump(
                by_alias=True, exclude_none=True
            ),
        }
