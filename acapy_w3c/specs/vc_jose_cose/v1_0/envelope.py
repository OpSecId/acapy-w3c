"""Secured credentials inside presentations.

Spec: 3.1.2, 3.2.2 and 3.3.2: "Verifiable Credentials secured in verifiable
presentations MUST use the Enveloped Verifiable Credential type" and
"Credentials in verifiable presentations MUST be secured."; 3.3.1: COSE
credentials in presentations "MUST be encoded using base64 as specified in
RFC2397".

Each enveloped credential must be a data: URL of a secured credential media
type whose content is a well-formed secured credential. Its signature is
verified when one of the known keys is the one its kid names; otherwise the
credential's issuer key is not known here, and a warning says so.
"""

import base64
import re
from urllib.parse import unquote

from . import cose, jose, sd_jwt
from .key_discovery import KeyDiscoveryError, discover_key
from .keys import VerificationMethod
from .media_types import CREDENTIAL, CREDENTIAL_MEDIA_TYPES, SECURING
from .validation import SecuringError

# RFC 2397: data:[<mediatype>][;base64],<data>
DATA_URL = re.compile(
    r"data:(?P<media>[^,;]*)(?P<params>(?:;[^,;]*)*),(?P<data>.*)", re.S
)


def parse_data_url(url) -> tuple[str, bool, str]:
    """The media type, the base64 flag and the data of a data: URL."""
    match = DATA_URL.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        raise SecuringError(f"{str(url)[:40]!r} is not a data: URL")
    params = [p.lower() for p in match["params"].split(";") if p]
    return match["media"].lower(), "base64" in params, match["data"]


def secured_credential(url) -> tuple[str, str | bytes]:
    """The securing mechanism and the secured credential of a data: URL."""
    media_type, is_base64, data = parse_data_url(url)
    mechanism = CREDENTIAL_MEDIA_TYPES.get(media_type)
    if mechanism is None:
        raise SecuringError(f"{media_type!r} is not a secured credential media type")
    if mechanism == "cose":
        if not is_base64:
            raise SecuringError("a COSE credential in a data: URL MUST be base64")
        return mechanism, cose.decode_base64(data)
    return mechanism, unquote(data)


def check_enveloped_credentials(
    document: dict, candidates: list[VerificationMethod]
) -> tuple[list[str], list[str]]:
    """Check each enveloped credential of a presentation: (errors, warnings)."""
    errors: list[str] = []
    warnings: list[str] = []
    items = document.get("verifiableCredential", [])
    for index, item in enumerate(items if isinstance(items, list) else [items]):
        path = f"verifiableCredential[{index}]"
        try:
            mechanism, secured = secured_credential(item.get("id"))
            securing = SECURING[(mechanism, CREDENTIAL)]
            parsed = {
                "jose": jose.decode_jws,
                "sd-jwt": sd_jwt.split,
                "cose": cose.decode_sign1,
            }[mechanism](secured)
            kid = parsed.kid
        except SecuringError as error:
            errors.append(f"{path}: {error}")
            continue
        try:
            if kid is None:
                raise KeyDiscoveryError("no kid")
            discover_key(kid, candidates)
        except KeyDiscoveryError:
            warnings.append(f"{path}: its issuer key is not known; signature not checked")
            continue
        verifier = {
            "jose": jose.verify_jose,
            "sd-jwt": sd_jwt.verify_sd_jwt,
            "cose": cose.verify_cose,
        }[mechanism]
        result = verifier(secured, candidates, securing.kind)
        errors += [f"{path}: {error}" for error in result.errors]
    return errors, warnings


def to_data_url(media_type: str, secured: str | bytes) -> str:
    """A secured credential as a data: URL (COSE as base64, 3.3.1)."""
    if isinstance(secured, bytes):
        return f"data:{media_type};base64," + base64.b64encode(secured).decode()
    return f"data:{media_type},{secured}"
