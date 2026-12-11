"""Errors carried as RFC 9457 problem details.

VC Data Integrity 1.0, 4.7 Processing Errors: "The type value of the error
object MUST be a URL that starts with the value https://w3id.org/security#
and ends with the value in the section listed below."
https://www.w3.org/TR/vc-data-integrity/#processing-errors

VC Data Model 2.0, 7.2 Problem Details: types under
``https://www.w3.org/TR/vc-data-model#``.
https://www.w3.org/TR/vc-data-model-2.0/#problem-details
"""

SECURITY = "https://w3id.org/security#"
VCDM = "https://www.w3.org/TR/vc-data-model#"
# Bitstring Status List v1.0, 3.5 Processing Errors: "The type value of the
# error object MUST be a URL that starts with the value
# https://www.w3.org/ns/credentials/status-list# and ends with the value in
# the section listed below."
STATUS_LIST = "https://www.w3.org/ns/credentials/status-list#"

# VC Data Integrity 1.0, 4.7 Processing Errors
PROOF_GENERATION_ERROR = "PROOF_GENERATION_ERROR"
PROOF_VERIFICATION_ERROR = "PROOF_VERIFICATION_ERROR"
PROOF_TRANSFORMATION_ERROR = "PROOF_TRANSFORMATION_ERROR"
INVALID_DOMAIN_ERROR = "INVALID_DOMAIN_ERROR"
INVALID_CHALLENGE_ERROR = "INVALID_CHALLENGE_ERROR"
# VC Data Integrity 1.0, 2.4.3 Securing Data Losslessly
DATA_LOSS_DETECTION_ERROR = "DATA_LOSS_DETECTION_ERROR"
# Controlled Identifiers v1.0, 3.4 Processing Errors
INVALID_VERIFICATION_METHOD_URL = "INVALID_VERIFICATION_METHOD_URL"
INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID = "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID"
INVALID_CONTROLLED_IDENTIFIER_DOCUMENT = "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT"
INVALID_VERIFICATION_METHOD = "INVALID_VERIFICATION_METHOD"
INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD = (
    "INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD"
)

# VC Data Model 2.0, 7.2 Problem Details
PARSING_ERROR = "PARSING_ERROR"
CRYPTOGRAPHIC_SECURITY_ERROR = "CRYPTOGRAPHIC_SECURITY_ERROR"
MALFORMED_VALUE_ERROR = "MALFORMED_VALUE_ERROR"
RANGE_ERROR = "RANGE_ERROR"

# Bitstring Status List v1.0, 3.5 Processing Errors
STATUS_RETRIEVAL_ERROR = "STATUS_RETRIEVAL_ERROR"
STATUS_VERIFICATION_ERROR = "STATUS_VERIFICATION_ERROR"
STATUS_LIST_LENGTH_ERROR = "STATUS_LIST_LENGTH_ERROR"

STATUS_LIST_ERRORS = {
    STATUS_RETRIEVAL_ERROR,
    STATUS_VERIFICATION_ERROR,
    STATUS_LIST_LENGTH_ERROR,
}

VCDM_ERRORS = {
    PARSING_ERROR,
    CRYPTOGRAPHIC_SECURITY_ERROR,
    MALFORMED_VALUE_ERROR,
    RANGE_ERROR,
}


class ProblemError(Exception):
    """An error with an RFC 9457 problem details representation."""

    def __init__(self, name: str, detail: str, *, base: str | None = None):
        """Create the error from its name (for example PROOF_VERIFICATION_ERROR)."""
        super().__init__(detail)
        self.name = name
        self.detail = detail
        self.base = base or base_of(name)

    @property
    def type(self) -> str:
        """The problem type URL."""
        return self.base + self.name

    def problem(self) -> dict:
        """The ProblemDetails map."""
        return {"type": self.type, "title": self.name, "detail": self.detail}


def base_of(name: str) -> str:
    """The problem type URL prefix of an error name."""
    if name in VCDM_ERRORS:
        return VCDM
    if name in STATUS_LIST_ERRORS:
        return STATUS_LIST
    return SECURITY


def problem(name: str, detail: str) -> dict:
    """A ProblemDetails map for an error name."""
    return ProblemError(name, detail).problem()
