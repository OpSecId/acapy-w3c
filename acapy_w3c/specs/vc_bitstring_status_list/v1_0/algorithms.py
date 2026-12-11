"""Bitstring Status List v1.0: data model checks and algorithms.

Spec: https://www.w3.org/TR/vc-bitstring-status-list/

- 2.1 BitstringStatusListEntry and 2.2 BitstringStatusListCredential:
  ``entry_problems`` and ``list_credential_problems``.
- 3. Algorithms: "If an implementation of any of the algorithms in this
  section processes a property defined in Section 2. Data Model whose value
  is malformed due to not complying with associated "MUST" statements, a
  MALFORMED_VALUE_ERROR MUST be raised."
- 3.1 Generate Algorithm: ``generate``.
- 3.2 Validate Algorithm: ``validate``.
- 3.3 Bitstring Generation Algorithm: ``generate_bitstring``.
- 3.4 Bitstring Expansion Algorithm: ``expand_bitstring``.
- 3.5 Processing Errors: problem types in ``common.problems``.
"""

import base64
import binascii
import gzip
import re
import zlib
from collections.abc import Awaitable, Callable

from ....common.problems import (
    MALFORMED_VALUE_ERROR,
    RANGE_ERROR,
    STATUS_LIST_LENGTH_ERROR,
    STATUS_RETRIEVAL_ERROR,
    STATUS_VERIFICATION_ERROR,
    ProblemError,
)

ENTRY_TYPE = "BitstringStatusListEntry"
LIST_CREDENTIAL_TYPE = "BitstringStatusListCredential"
LIST_TYPE = "BitstringStatusList"

# 2.2: "The uncompressed bitstring MUST be at least 16KB in size."
MIN_BITSTRING_BYTES = 16 * 1024
# 3.2 step 2: "Let minimumNumberOfEntries be 131,072 unless a different lower
# bound is established by a specific ecosystem specification."
MIN_ENTRIES = 131_072

# 2.1 statusListIndex: "an arbitrary size integer greater than or equal to
# 0, expressed as a string in base 10"
BASE10 = re.compile(r"0|[1-9][0-9]*")
# 2.1 statusMessage: "status, a string representing the hexadecimal value of
# the status prefixed with 0x"
HEX_STATUS = re.compile(r"0x[0-9a-fA-F]+")
URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S+")
# 2.1 statusPurpose: revocation is "Used to cancel the validity" and
# suspension "Used to temporarily prevent the acceptance" of a credential;
# refresh "does not invalidate the verifiable credential", and message
# conveys a message.
INVALIDATING_PURPOSES = {"revocation", "suspension"}

Dereference = Callable[[str], Awaitable[dict]]
VerifyCredential = Callable[[dict], Awaitable[tuple[bool, list]]]


def as_list(value) -> list:
    """A value as a list (a single value becomes a list of one)."""
    return value if isinstance(value, list) else [value]


def is_url(value) -> bool:
    """A string with a scheme, as VCDM 2.0 URLs are."""
    return isinstance(value, str) and URL.fullmatch(value) is not None


def status_size(entry: dict) -> int:
    """2.1: "If statusSize is not present ... statusSize MUST be processed as 1"."""
    return entry.get("statusSize", 1)


def entry_problems(entry) -> list[str]:
    """The 2.1 BitstringStatusListEntry MUST statements an entry breaks."""
    if not isinstance(entry, dict):
        return ["the status entry is not an object"]
    problems = []
    # "If present, the value is expected to be a URL ... It MUST NOT be the
    # URL for the status list."
    if "id" in entry and entry["id"] == entry.get("statusListCredential"):
        problems.append("id is the URL of the status list")
    # "The type property MUST be BitstringStatusListEntry."
    if entry.get("type") != ENTRY_TYPE:
        problems.append(f"type is not {ENTRY_TYPE}")
    # "The purpose of the status entry MUST be a string."
    if not isinstance(entry.get("statusPurpose"), str):
        problems.append("statusPurpose is not a string")
    # "The statusListIndex property MUST be an arbitrary size integer greater
    # than or equal to 0, expressed as a string in base 10."
    index = entry.get("statusListIndex")
    if not (isinstance(index, str) and BASE10.fullmatch(index)):
        problems.append("statusListIndex is not a base 10 integer string >= 0")
    # "The statusListCredential property MUST be a URL to a verifiable
    # credential."
    if not is_url(entry.get("statusListCredential")):
        problems.append("statusListCredential is not a URL")
    problems.extend(size_and_message_problems(entry))
    # "If present, its value MUST be a URL or an array of URLs"
    if "statusReference" in entry and not all(
        is_url(url) for url in as_list(entry["statusReference"])
    ):
        problems.append("statusReference is not a URL or an array of URLs")
    return problems


def size_and_message_problems(entry: dict) -> list[str]:
    """2.1 statusSize and statusMessage."""
    size = status_size(entry)
    # "If present, statusSize MUST be an integer greater than zero."
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        return ["statusSize is not an integer greater than zero"]
    # "If statusSize is provided and is greater than 1, then the property
    # credentialStatus.statusMessage MUST be present"
    if "statusMessage" not in entry:
        if size > 1:
            return ["statusSize is greater than 1 and statusMessage is missing"]
        return []
    messages = entry["statusMessage"]
    # "the statusMessage property MUST be an array, the length of which MUST
    # equal the number of possible status messages indicated by statusSize
    # (e.g., statusMessage array MUST have 2 elements if statusSize has 1
    # bit, 4 elements if statusSize has 2 bits ..."
    if not isinstance(messages, list):
        return ["statusMessage is not an array"]
    if len(messages) != 2**size:
        return [f"statusMessage does not have 2^statusSize ({2**size}) items"]
    # "each element MUST contain the two properties described below"
    for item in messages:
        if not (
            isinstance(item, dict)
            and isinstance(item.get("status"), str)
            and HEX_STATUS.fullmatch(item["status"])
            and isinstance(item.get("message"), str)
        ):
            return ["a statusMessage item has no 0x status string or message string"]
    return []


def list_credential_problems(credential) -> list[str]:
    """The 2.2 BitstringStatusListCredential MUST statements a credential breaks."""
    if not isinstance(credential, dict):
        return ["the status list credential is not an object"]
    problems = []
    # 2.1: "the resulting verifiable credential MUST have type property that
    # includes the BitstringStatusListCredential value"; 2.2: "MUST express a
    # type property that includes the BitstringStatusListCredential value"
    if LIST_CREDENTIAL_TYPE not in as_list(credential.get("type", [])):
        problems.append(f"type does not include {LIST_CREDENTIAL_TYPE}")
    subject = credential.get("credentialSubject")
    if not isinstance(subject, dict):
        return [*problems, "credentialSubject is not a single object"]
    # "The type of the credential subject, which is the status list, MUST be
    # BitstringStatusList."
    if subject.get("type") != LIST_TYPE:
        problems.append(f"credentialSubject.type is not {LIST_TYPE}")
    # "statusPurpose, MUST be one or more strings"
    purposes = subject.get("statusPurpose")
    if not purposes or not all(isinstance(p, str) for p in as_list(purposes)):
        problems.append("credentialSubject.statusPurpose is not one or more strings")
    # "credentialSubject.statusSize MUST be specified when this
    # statusPurpose value [message] is used."
    elif "message" in as_list(purposes) and "statusSize" not in subject:
        problems.append("statusPurpose message without credentialSubject.statusSize")
    if not isinstance(subject.get("encodedList"), str):
        problems.append("credentialSubject.encodedList is not a string")
    return problems


def raise_malformed(problems: list[str], what: str) -> None:
    """3.: "a MALFORMED_VALUE_ERROR MUST be raised"."""
    if problems:
        raise ProblemError(MALFORMED_VALUE_ERROR, f"{what}: " + "; ".join(problems))


def find_entries(document) -> list[dict]:
    """Every object typed BitstringStatusListEntry in a document."""
    found = []
    if isinstance(document, list):
        for item in document:
            found.extend(find_entries(item))
    elif isinstance(document, dict):
        if ENTRY_TYPE in as_list(document.get("type", [])):
            found.append(document)
        for value in document.values():
            found.extend(find_entries(value))
    return found


# 3.3 Bitstring Generation Algorithm


def set_bits(bitstring: bytearray, position: int, size: int, value: int) -> None:
    """Write ``value`` as ``size`` bits starting at ``position``.

    2.2 encodedList: "the first index, with a value of zero (0), is located at
    the left-most bit in the bitstring". Bit 0 is the high bit of byte 0.
    """
    for offset in range(size):
        bit = position + offset
        mask = 0x80 >> (bit % 8)
        if (value >> (size - 1 - offset)) & 1:
            bitstring[bit // 8] |= mask
        else:
            bitstring[bit // 8] &= ~mask & 0xFF


def get_bits(bitstring: bytes, position: int, size: int) -> int:
    """Read ``size`` bits starting at ``position`` as an unsigned integer."""
    value = 0
    for offset in range(size):
        bit = position + offset
        value = (value << 1) | ((bitstring[bit // 8] >> (7 - bit % 8)) & 1)
    return value


def generate_bitstring(
    statuses: dict[int, int],
    *,
    status_size: int = 1,
    length_bytes: int = MIN_BITSTRING_BYTES,
) -> str:
    """3.3 Bitstring Generation Algorithm.

    ``statuses`` maps the statusListIndex of each issued credential to its
    status value.
    """
    # 1. "Let bitstring be a list of bits with a minimum size of 16KB, where
    # each bit is initialized to 0 (zero)."
    bitstring = bytearray(max(length_bytes, MIN_BITSTRING_BYTES))
    # 2. "For each value in bitstring, if there is a corresponding
    # statusListIndex value in a credential in issuedCredentials, set the
    # value to the appropriate status. The position of the value is computed
    # as statusListIndex times the statusSize."
    for index, value in statuses.items():
        position = int(index) * status_size
        if position + status_size > len(bitstring) * 8:
            raise ProblemError(
                RANGE_ERROR, f"statusListIndex {index} is outside the list"
            )
        set_bits(bitstring, position, status_size, value)
    # 3. "Generate a compressed bitstring by using the GZIP compression
    # algorithm [RFC1952] on the bitstring and then Multibase-encode the
    # result using base64url (with no padding)."
    compressed = gzip.compress(bytes(bitstring), mtime=0)
    # 4. "Return the compressed bitstring."
    return "u" + base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")


# 3.4 Bitstring Expansion Algorithm


def expand_bitstring(compressed_bitstring) -> bytes:
    """3.4 Bitstring Expansion Algorithm.

    2.2 encodedList: "MUST be a Multibase-encoded base64url (with no padding)
    [RFC4648] representation of the GZIP-compressed [RFC1952] bitstring".
    A list under 16KB is refused by the Validate Algorithm, step 9, with
    STATUS_LIST_LENGTH_ERROR.
    """
    # 1. "Let compressed bitstring be a compressed status list bitstring."
    if not isinstance(compressed_bitstring, str) or not compressed_bitstring.startswith(
        "u"
    ):
        raise ProblemError(
            MALFORMED_VALUE_ERROR, "encodedList is not a Multibase base64url string"
        )
    data = compressed_bitstring[1:]
    if "=" in data:
        raise ProblemError(MALFORMED_VALUE_ERROR, "encodedList has base64url padding")
    # 2. "Generate an uncompressed bitstring by using the Multibase-decode
    # algorithm on the compressed bitstring and then expanding the output
    # using the GZIP decompression algorithm [RFC1952]."
    try:
        raw = base64.b64decode(
            data + "=" * (-len(data) % 4), altchars=b"-_", validate=True
        )
        uncompressed = gzip.decompress(raw)
    except (binascii.Error, ValueError, OSError, EOFError, zlib.error) as error:
        raise ProblemError(
            MALFORMED_VALUE_ERROR,
            f"encodedList is not a base64url GZIP-compressed bitstring: {error}",
        ) from error
    # 3. "Return the uncompressed bitstring."
    return uncompressed


# 3.1 Generate Algorithm


async def generate(
    status_list_credential: dict,
    statuses: dict[int, int],
    secure: Callable[[dict], Awaitable[dict]],
    *,
    status_size: int = 1,
) -> dict:
    """3.1 Generate Algorithm: the secured status list credential.

    ``status_list_credential`` is "an unsigned BitstringStatusListCredential
    without the encodedList property set"; ``statuses`` holds the status of
    each issued credential by statusListIndex; ``secure`` adds the proof.
    Publishing is the caller's: the status service serves the result.
    """
    # 1. "Let issued credentials be a list of all issued verifiable
    # credentials." (``statuses``)
    # 2. "Let statusListCredential be an unsigned
    # BitstringStatusListCredential without the encodedList property set."
    credential = dict(status_list_credential)
    subject = dict(credential["credentialSubject"])
    # 3. "Generate a compressed bitstring by passing issued credentials to
    # the Bitstring Generation Algorithm."
    compressed = generate_bitstring(statuses, status_size=status_size)
    # 4. "Set the encodedList to compressed bitstring."
    subject["encodedList"] = compressed
    credential["credentialSubject"] = subject
    raise_malformed(list_credential_problems(credential), "status list credential")
    # 5. "Generate a proof for the statusListCredential and publish it to the
    # endpoint listed in the verifiable credential."
    return await secure(credential)


# 3.2 Validate Algorithm


async def dereference_list(url: str, dereference: Dereference) -> dict:
    """3.2 step 4, retrieval: STATUS_RETRIEVAL_ERROR when it fails."""
    try:
        list_credential = await dereference(url)
    except ProblemError:
        raise
    except Exception as error:  # noqa: BLE001 - any failure is a retrieval error
        raise ProblemError(
            STATUS_RETRIEVAL_ERROR, f"dereferencing {url} failed: {error}"
        ) from error
    if not isinstance(list_credential, dict):
        raise ProblemError(STATUS_RETRIEVAL_ERROR, f"{url} is not a JSON object")
    raise_malformed(list_credential_problems(list_credential), url)
    return list_credential


async def validate(
    entry: dict,
    *,
    dereference: Dereference,
    verify: VerifyCredential,
    minimum_entries: int = MIN_ENTRIES,
) -> dict:
    """3.2 Validate Algorithm for one BitstringStatusListEntry.

    ``dereference`` returns the credential at a statusListCredential URL;
    ``verify`` verifies its proofs, returning (verified, problem details).
    Returns the result map: status, purpose, valid, and message for the
    message purpose.
    """
    # 1. "Let credentialToValidate be a verifiable credential containing a
    # credentialStatus entry that is a BitstringStatusListEntry."
    raise_malformed(entry_problems(entry), "credentialStatus")
    # 2. "Let minimumNumberOfEntries be 131,072 ..." (``minimum_entries``)
    # 3. "Let status purpose be the value of statusPurpose in the
    # credentialStatus entry"
    purpose = entry["statusPurpose"]
    # 4. "Dereference the statusListCredential URL, and ensure that all
    # proofs verify successfully. If the dereference fails, raise a
    # STATUS_RETRIEVAL_ERROR. If any of the proof verifications fail, raise
    # a STATUS_VERIFICATION_ERROR."
    url = entry["statusListCredential"]
    list_credential = await dereference_list(url, dereference)
    verified, problems = await verify(list_credential)
    if not verified:
        details = "; ".join(str(p.get("detail", p)) for p in problems)
        raise ProblemError(
            STATUS_VERIFICATION_ERROR,
            f"the status list credential {url} did not verify: {details}",
        )
    subject = list_credential["credentialSubject"]
    # 5. "Verify that the status purpose is equal to a statusPurpose value in
    # the statusListCredential. ... If the values are not equal, raise a
    # STATUS_VERIFICATION_ERROR."
    if purpose not in as_list(subject["statusPurpose"]):
        raise ProblemError(
            STATUS_VERIFICATION_ERROR,
            f"statusPurpose {purpose!r} is not a purpose of {url}",
        )
    # 6. "Let compressed bitstring be the value of the encodedList property"
    # 7. "Let credentialIndex be the value of the statusListIndex property"
    credential_index = int(entry["statusListIndex"])
    size = status_size(entry)
    # 8. "Generate a revocation bitstring by passing compressed bitstring to
    # the Bitstring Expansion Algorithm."
    bitstring = expand_bitstring(subject["encodedList"])
    # 9. "If the length of the revocation bitstring divided by statusSize is
    # less than minimumNumberOfEntries, raise a STATUS_LIST_LENGTH_ERROR."
    if len(bitstring) * 8 // size < minimum_entries:
        raise ProblemError(
            STATUS_LIST_LENGTH_ERROR,
            f"{url} has {len(bitstring) * 8 // size} entries, under {minimum_entries}",
        )
    # 10. "Let status be the value in the bitstring at the position indicated
    # by the credentialIndex multiplied by the size. If the credentialIndex
    # multiplied by the size is a value outside of the range of the
    # bitstring, a RANGE_ERROR MUST be raised."
    position = credential_index * size
    if position + size > len(bitstring) * 8:
        raise ProblemError(
            RANGE_ERROR, f"statusListIndex {credential_index} is outside {url}"
        )
    status = get_bits(bitstring, position, size)
    # 11. "Let result be an empty map."
    # 12. "Set the status key in result to status, and set the purpose key in
    # result to the value of statusPurpose."
    # 13. "If status is 0, set the valid key in result to true; otherwise, set
    # it to false."
    result = {"status": status, "purpose": purpose, "valid": status == 0}
    # 14. "If the statusPurpose is message, set the message key in result to
    # the corresponding message of the value as indicated in the
    # statusMessages array."
    if purpose == "message":
        result["message"] = message_for(entry, status)
    # 15. "Return result."
    return result


def message_for(entry: dict, status: int) -> str:
    """The statusMessage message for a status value.

    2.1: "If the statusMessage array is not present, the message values
    associated with the status bit values of 1 and 0 are "set" and "unset",
    respectively."
    """
    if "statusMessage" not in entry:
        return "set" if status else "unset"
    for item in entry["statusMessage"]:
        if int(item["status"], 16) == status:
            return item["message"]
    return "undefined"


async def check_credential_status(
    credential: dict, *, dereference: Dereference, verify: VerifyCredential
) -> tuple[bool, list, list]:
    """Check each credentialStatus entry: (verified, results, problem details).

    Entries of other types are reported as not checked, without failing.
    A valid of false fails verification for the revocation and suspension
    purposes; refresh and message statuses are reported only.
    """
    verified = True
    results = []
    errors = []
    for entry in as_list(credential.get("credentialStatus")):
        if not isinstance(entry, dict) or entry.get("type") != ENTRY_TYPE:
            results.append({"verified": False, "input": entry, "checked": False})
            continue
        try:
            result = await validate(entry, dereference=dereference, verify=verify)
        except ProblemError as error:
            verified = False
            errors.append(error.problem())
            results.append({"verified": False, "input": entry})
            continue
        ok = result["valid"] or result["purpose"] not in INVALIDATING_PURPOSES
        if not ok:
            verified = False
            errors.append(
                ProblemError(
                    STATUS_VERIFICATION_ERROR,
                    f"the credential's {result['purpose']} status is set "
                    f"(index {entry['statusListIndex']} of "
                    f"{entry['statusListCredential']})",
                ).problem()
            )
        results.append({"verified": ok, "input": entry, "result": result})
    return verified, results, errors
