"""The ecdsa-xi-2023 cryptosuite.

Spec: 3.2.3 ecdsa-xi-2023
https://www.w3.org/TR/vc-barcodes/#ecdsa-xi-2023

ecdsa-rdfc-2019 with "extra information" (the optical barcode data) added to
what the signature protects. It will register with the Data Integrity
cryptosuite registry, like the cryptosuite spec packages.
"""

CRYPTOSUITE = "ecdsa-xi-2023"
