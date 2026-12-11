"""Data models for Bitstring Status List v1.0.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from ....common.models import SpecModel


class BitstringStatusListEntry(SpecModel):
    """A credentialStatus entry of type BitstringStatusListEntry.

    Spec: 2.1 BitstringStatusListEntry
    https://www.w3.org/TR/vc-bitstring-status-list/#bitstringstatuslistentry
    """


class BitstringStatusListCredential(SpecModel):
    """A status list credential.

    Spec: 2.2 BitstringStatusListCredential
    https://www.w3.org/TR/vc-bitstring-status-list/#bitstringstatuslistcredential
    """


class ProcessingError(SpecModel):
    """An error raised by an algorithm.

    Spec: 3.5 Processing Errors
    https://www.w3.org/TR/vc-bitstring-status-list/#processing-errors
    """
