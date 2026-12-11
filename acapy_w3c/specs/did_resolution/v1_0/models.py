"""Data models for DID resolution.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel


class SpecModel(BaseModel):
    """Base for the spec's data structures: camelCase JSON, extra keys kept."""

    model_config = ConfigDict(
        alias_generator=to_camel, populate_by_name=True, extra="allow"
    )


class ResolutionOptions(SpecModel):
    """DID resolution options.

    Spec: 4.1 DID Resolution Options
    https://www.w3.org/TR/did-resolution/#did-resolution-options
    """


class DidResolutionMetadata(SpecModel):
    """DID resolution metadata.

    Spec: 4.2 DID Resolution Metadata
    https://www.w3.org/TR/did-resolution/#did-resolution-metadata
    """


class DidDocumentMetadata(SpecModel):
    """DID document metadata.

    Spec: 4.3 DID Document Metadata
    https://www.w3.org/TR/did-resolution/#did-document-metadata
    """


class ResolutionError(SpecModel):
    """An error returned in DID resolution metadata.

    Spec: 8. Errors
    https://www.w3.org/TR/did-resolution/#errors
    """


class ResolutionResult(SpecModel):
    """The DID resolution result.

    Spec: 7. DID Resolution Result
    https://www.w3.org/TR/did-resolution/#did-resolution-result
    """
