"""Data models for Recognized Entities v1.0.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from ....common.models import SpecModel


class RecognizedEntity(SpecModel):
    """An entity recognized by an issuer.

    Spec: 3.2 RecognizedEntity
    https://www.w3.org/TR/vc-recognized-entities/#recognizedentity
    """


class RecognizedAction(SpecModel):
    """An action an entity is recognized to perform.

    Spec: 3.3 RecognizedAction
    https://www.w3.org/TR/vc-recognized-entities/#recognizedaction
    """


class RecognizedEntityCredential(SpecModel):
    """A credential listing recognized entities.

    Spec: 3.4 RecognizedEntityCredential
    https://www.w3.org/TR/vc-recognized-entities/#recognizedentitycredential
    """


class CredentialValidator(SpecModel):
    """A credential validator declared by a recognized action.

    Spec: 3.5 Credential Validators
    https://www.w3.org/TR/vc-recognized-entities/#credential-validators
    """


class ProcessingError(SpecModel):
    """An error raised by an algorithm.

    Spec: 4.5 Errors
    https://www.w3.org/TR/vc-recognized-entities/#errors
    """
