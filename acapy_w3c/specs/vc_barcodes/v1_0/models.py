"""Data models for VC Barcodes v1.0.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from ....common.models import SpecModel


class OpticalBarcodeCredential(SpecModel):
    """A credential securing the data in an optical barcode.

    Spec: 2.1 OpticalBarcodeCredential
    https://www.w3.org/TR/vc-barcodes/#opticalbarcodecredential
    """


class MachineReadableZone(SpecModel):
    """A credential subject of type MachineReadableZone.

    Spec: 2.1.1 MachineReadableZone
    https://www.w3.org/TR/vc-barcodes/#machinereadablezone
    """


class TerseBitstringStatusListEntry(SpecModel):
    """A compact credentialStatus entry.

    Spec: 2.2 TerseBitstringStatusListEntry
    https://www.w3.org/TR/vc-barcodes/#tersebitstringstatuslistentry
    """
