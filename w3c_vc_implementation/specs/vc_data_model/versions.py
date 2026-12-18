"""Which version of the VC Data Model a document follows.

A document whose first @context is https://www.w3.org/2018/credentials/v1
is a VC Data Model v1.1 document (v1.1, 4.1 Contexts); every other document
is checked as VC Data Model v2.0, so its errors are those v2.0 reports
(including "the first item is not https://www.w3.org/ns/credentials/v2").
"""

from .v1_1 import validation as v1_1
from .v2_0 import validation as v2_0

# Validity period properties: (start, end) of each version. v1.1 4.6
# issuanceDate is "the date and time the credential becomes valid" and 4.8
# expirationDate "the date and time the credential ceases to be valid".
VALIDITY_PERIOD = {
    "1.1": ("issuanceDate", "expirationDate"),
    "2.0": ("validFrom", "validUntil"),
}


def version_of(document) -> str:
    """The version of a document: 1.1 for a VC 1.1 document, otherwise 2.0."""
    return "1.1" if v1_1.is_v1_1(document) else "2.0"


def credential_problems(document, *, json_ld: bool = True) -> list[dict]:
    """The conformance problems of a credential, by its version."""
    module = v1_1 if v1_1.is_v1_1(document) else v2_0
    return module.credential_problems(document, json_ld=json_ld)


def presentation_problems(document, *, json_ld: bool = True) -> list[dict]:
    """The conformance problems of a presentation, by its version."""
    module = v1_1 if v1_1.is_v1_1(document) else v2_0
    return module.presentation_problems(document, json_ld=json_ld)


def parse_datetime(document, value: str):
    """A date of the document's version as an aware datetime."""
    module = v1_1 if v1_1.is_v1_1(document) else v2_0
    return module.parse_datetime(value)
