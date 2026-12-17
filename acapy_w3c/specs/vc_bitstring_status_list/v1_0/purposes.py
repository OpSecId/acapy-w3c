"""Status purposes: the statusPurpose values and how each is handled.

Spec: 2.1 BitstringStatusListEntry, statusPurpose: "While the value of the
string is arbitrary, the following values MUST be used for their intended
purpose"
https://www.w3.org/TR/vc-bitstring-status-list/#bitstringstatuslistentry
"""

# "Used to signal that an updated verifiable credential is available via the
# credential's refresh service feature. This status does not invalidate the
# verifiable credential and is not reversible."
REFRESH = "refresh"
# "Used to cancel the validity of a verifiable credential. This status is not
# reversible."
REVOCATION = "revocation"
# "Used to temporarily prevent the acceptance of a verifiable credential.
# This status is reversible."
SUSPENSION = "suspension"
# "Used to convey an arbitrary message related to the status of the
# verifiable credential."
MESSAGE = "message"

PURPOSES = (REFRESH, REVOCATION, SUSPENSION, MESSAGE)

# The purposes whose set status makes a credential not valid; refresh and
# message statuses are reported only.
INVALIDATING_PURPOSES = {REVOCATION, SUSPENSION}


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
