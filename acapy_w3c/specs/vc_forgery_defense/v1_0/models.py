"""Data models for VC Forgery Defense v1.0.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from ....common.models import SpecModel


class WitnessListCredential(SpecModel):
    """A credential that publishes a witness list.

    Spec: 4.1 Witness List Credential
    https://www.w3.org/TR/vc-forgery-defense/#witness-list-credential
    """


class WitnessListEntry(SpecModel):
    """A credential's entry in a witness list.

    Spec: 4.2 Witness List Entry
    https://www.w3.org/TR/vc-forgery-defense/#witness-list-entry
    """
