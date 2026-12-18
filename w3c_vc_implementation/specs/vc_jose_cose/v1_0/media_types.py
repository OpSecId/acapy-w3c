"""Media types for secured credentials and presentations.

Spec: 6.1 Media Types
https://www.w3.org/TR/vc-jose-cose/#media-types

Section 3: "It is RECOMMENDED that media types be used to distinguish
verifiable credentials and verifiable presentations from other kinds of
secured JSON or CBOR."
"""

from dataclasses import dataclass

VC_JWT = "application/vc+jwt"
VP_JWT = "application/vp+jwt"
VC_SD_JWT = "application/vc+sd-jwt"
VP_SD_JWT = "application/vp+sd-jwt"
VC_COSE = "application/vc+cose"
VP_COSE = "application/vp+cose"

# The unsecured documents (the cty / content type values)
VC = "application/vc"
VP = "application/vp"

CREDENTIAL = "credential"
PRESENTATION = "presentation"

JOSE = "jose"
SD_JWT = "sd-jwt"
COSE = "cose"


@dataclass(frozen=True)
class Securing:
    """The media types of one securing mechanism for one kind of document.

    ``typ`` and ``cty`` are the JOSE header values (3.1.1, 3.1.2, 3.2.1,
    3.2.2: typ "SHOULD be" vc+jwt ..., cty, "when present, SHOULD be" vc or
    vp); for COSE, ``media_type`` is the typ (16) value and ``content_type``
    the content type (3) value (3.3.1, 3.3.2).
    """

    mechanism: str
    kind: str
    media_type: str
    content_type: str

    @property
    def typ(self) -> str:
        """The JOSE typ: the media type without "application/" (RFC 7515 4.1.9)."""
        return self.media_type.removeprefix("application/")

    @property
    def cty(self) -> str:
        """The JOSE cty: the content type without "application/"."""
        return self.content_type.removeprefix("application/")


SECURING = {
    (JOSE, CREDENTIAL): Securing(JOSE, CREDENTIAL, VC_JWT, VC),
    (JOSE, PRESENTATION): Securing(JOSE, PRESENTATION, VP_JWT, VP),
    (SD_JWT, CREDENTIAL): Securing(SD_JWT, CREDENTIAL, VC_SD_JWT, VC),
    (SD_JWT, PRESENTATION): Securing(SD_JWT, PRESENTATION, VP_SD_JWT, VP),
    (COSE, CREDENTIAL): Securing(COSE, CREDENTIAL, VC_COSE, VC),
    (COSE, PRESENTATION): Securing(COSE, PRESENTATION, VP_COSE, VP),
}

# Media type of an enveloped credential -> its securing mechanism
CREDENTIAL_MEDIA_TYPES = {VC_JWT: JOSE, VC_SD_JWT: SD_JWT, VC_COSE: COSE}


def same_media_type(value, expected: str) -> bool:
    """Whether a typ or cty value names a media type, with or without "application/".

    RFC 7515 4.1.9 and 4.1.10: "application/" may be left out, and media
    type names are compared case-insensitively.
    """
    if not isinstance(value, str):
        return False
    value = value.lower()
    if "/" not in value:
        value = "application/" + value
    return value == expected.lower()
