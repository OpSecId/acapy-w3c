"""Data models for VC Data Model v2.0.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from ....common.models import SpecModel


class VerifiableCredential(SpecModel):
    """A verifiable credential.

    Spec: 4.2 Verifiable Credentials
    https://www.w3.org/TR/vc-data-model-2.0/#verifiable-credentials
    """


class VerifiablePresentation(SpecModel):
    """A verifiable presentation.

    Spec: 4.13 Verifiable Presentations
    https://www.w3.org/TR/vc-data-model-2.0/#verifiable-presentations
    """


class ProblemDetails(SpecModel):
    """A problem detail returned by an algorithm.

    Spec: 7.2 Problem Details
    https://www.w3.org/TR/vc-data-model-2.0/#problem-details
    """
