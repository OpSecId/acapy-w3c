"""Algorithms for encoding credentials to and from barcodes."""


async def encode_vc_to_qr_code(input_document: dict, options: dict) -> str:
    """Encode a verifiable credential as QR Code text.

    Spec: 3.1.1 Encode VC to QR Code
    https://www.w3.org/TR/vc-barcodes/#encode-vc-to-qr-code
    """
    raise NotImplementedError


async def decode_qr_code_to_vc(input_document: str, options: dict) -> dict:
    """Decode QR Code text to a verifiable credential.

    Spec: 3.1.2 Decode QR Code to VC
    https://www.w3.org/TR/vc-barcodes/#decode-qr-code-to-vc
    """
    raise NotImplementedError


async def encode_optical_barcode_credential(optical_data: bytes, issuer_url: str) -> dict:
    """Secure the data in an optical barcode with an OpticalBarcodeCredential.

    Spec: 3.2.1 Encode OpticalBarcodeCredential
    https://www.w3.org/TR/vc-barcodes/#encode-opticalbarcodecredential
    """
    raise NotImplementedError


async def decode_optical_barcode_credential(optical_data: bytes) -> dict:
    """Extract the OpticalBarcodeCredential from scanned barcode data.

    Spec: 3.2.2 Decode OpticalBarcodeCredential
    https://www.w3.org/TR/vc-barcodes/#decode-opticalbarcodecredential
    """
    raise NotImplementedError
