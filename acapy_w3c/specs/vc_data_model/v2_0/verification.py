"""Verification of verifiable credentials and presentations.

Spec: VC Data Model v2.0, 7.1 Verification
https://www.w3.org/TR/vc-data-model-2.0/#verification

The securing mechanism is VC Data Integrity 1.0 (embedded proofs), with the
cryptosuites registered by the cryptosuite specs.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone

from ....common.problems import (
    CRYPTOGRAPHIC_SECURITY_ERROR,
    MALFORMED_VALUE_ERROR,
    PARSING_ERROR,
    PROOF_VERIFICATION_ERROR,
    RANGE_ERROR,
    ProblemError,
    problem,
)
from ...vc_data_integrity.v1_0.algorithms import verify_proof
from .validation import (
    as_list,
    credential_problems,
    is_enveloped,
    parse_datetime,
    presentation_problems,
)

VC_MEDIA_TYPE = "application/vc"
VP_MEDIA_TYPE = "application/vp"


@dataclass
class Result:
    """The map 7.1 Verification returns, plus per-check results."""

    status: bool
    document: dict | None = None
    media_type: str | None = None
    controller: str | None = None
    warnings: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    # VCALM verify results: proof, validFrom, validUntil, credentialStatus...
    results: dict = field(default_factory=dict)


def controller_of(proof) -> str | None:
    """The controller of a proof's verification method: its DID, for DID URLs."""
    method = proof.get("verificationMethod") if isinstance(proof, dict) else None
    if isinstance(method, str):
        return method.split("#", 1)[0]
    if isinstance(method, dict):
        return method.get("controller")
    return None


def proofs_of(document: dict) -> list:
    """A document's proofs as a list."""
    return [p for p in as_list(document.get("proof")) if p is not None]


async def secure(
    document, media_type: str, purpose: str, *, challenge=None, domain=None, profile=None
) -> Result:
    """Step 1 of 7.1: check that the securing mechanism protects the document."""
    if not isinstance(document, dict) or "proof" not in document:
        return Result(
            status=False,
            errors=[problem(PARSING_ERROR, "the document has no securing mechanism")],
        )
    verification = await verify_proof(
        media_type,
        document,
        expected_proof_purpose=purpose,
        domain=domain,
        challenge=challenge,
        profile=profile,
    )
    result = Result(
        status=verification.verified,
        document=verification.verified_document,
        media_type=verification.media_type,
        errors=list(verification.errors),
        results={"proof": verification.proofs},
    )
    if verification.verified:
        controllers = {controller_of(p) for p in proofs_of(document)}
        result.controller = controllers.pop() if len(controllers) == 1 else None
    else:
        # 1.2: "If result.status is set to false, add a
        # CRYPTOGRAPHIC_SECURITY_ERROR to result.errors."
        result.errors.append(
            problem(CRYPTOGRAPHIC_SECURITY_ERROR, "the proof does not verify")
        )
    return result


def check_validity_period(credential: dict, result: Result, now=None) -> None:
    """Timeliness: the credential is valid now (VCDM 4.9; VCALM verify results)."""
    now = now or datetime.now(timezone.utc)
    for name, in_range in (
        ("validFrom", lambda t: t <= now),
        ("validUntil", lambda t: now <= t),
    ):
        if name not in credential:
            continue
        value = credential[name]
        verified = in_range(parse_datetime(value))
        result.results[name] = {"verified": verified, "input": value}
        if not verified:
            result.status = False
            result.errors.append(
                problem(
                    RANGE_ERROR,
                    f"{name} {value} "
                    + ("is in the future" if name == "validFrom" else "has passed"),
                )
            )


async def verify_credential(
    credential, *, profile=None, check_status=None, now=None
) -> Result:
    """Verify a verifiable credential (7.1), then its validity period and status.

    ``check_status`` is an optional coroutine that verifies the credential's
    credentialStatus entries and returns (verified, results, errors).
    """
    if not isinstance(credential, dict):
        return Result(
            status=False,
            errors=[problem(PARSING_ERROR, "a verifiable credential is a JSON object")],
        )
    # Conforming document first: the order of the steps MAY differ "as long
    # as the implementation returns errors for the same invalid inputs"
    malformed = credential_problems({k: v for k, v in credential.items() if k != "proof"})
    if malformed:
        return Result(status=False, errors=malformed)
    result = await secure(credential, VC_MEDIA_TYPE, "assertionMethod", profile=profile)
    if not result.status:
        result.document = None
        return result
    check_validity_period(credential, result, now)
    if check_status is not None and "credentialStatus" in credential:
        verified, results, errors = await check_status(credential)
        result.results["credentialStatus"] = results
        if not verified:
            result.status = False
            result.errors.extend(errors)
    if not result.status:
        result.document = None
    return result


async def verify_presentation(
    presentation,
    *,
    challenge=None,
    domain=None,
    profile=None,
    check_status=None,
    now=None,
) -> tuple[Result, list[Result]]:
    """Verify a verifiable presentation and the credentials in it.

    Returns the presentation result and one result per credential.
    """
    if not isinstance(presentation, dict):
        return Result(
            status=False,
            errors=[problem(PARSING_ERROR, "a verifiable presentation is a JSON object")],
        ), []
    malformed = presentation_problems(
        {k: v for k, v in presentation.items() if k != "proof"}
    )
    if malformed:
        return Result(status=False, errors=malformed), []
    result = await secure(
        presentation,
        VP_MEDIA_TYPE,
        "authentication",
        challenge=challenge,
        domain=domain,
        profile=profile,
    )
    holder = presentation.get("holder")
    holder_id = holder.get("id") if isinstance(holder, dict) else holder
    if challenge is not None:
        result.results["challenge"] = {"verified": result.status, "input": challenge}
    if domain is not None:
        result.results["domain"] = {"verified": result.status, "input": domain}
    check_holder(presentation, holder_id, result)
    credential_results = [
        await verify_presented(credential, holder_id, result, profile, check_status, now)
        for credential in as_list(presentation.get("verifiableCredential", []))
    ]
    if not all(outcome.status for outcome in credential_results):
        result.status = False
    if not result.status:
        result.document = None
    return result, credential_results


def check_holder(presentation: dict, holder_id, result: Result) -> None:
    """Check the presentation's holder against its proofs' controllers.

    VCALM 3.3.2: "Checking that the holder in the presentation matches the
    verification method used in the presentation's proof".
    """
    if holder_id is None or not result.status:
        return
    matches = all(controller_of(p) == holder_id for p in proofs_of(presentation))
    result.results["holder"] = {"verified": matches, "input": holder_id}
    if not matches:
        result.status = False
        result.errors.append(
            problem(
                PROOF_VERIFICATION_ERROR,
                "the holder is not the controller of the presentation's "
                "verification method",
            )
        )


async def verify_presented(
    credential, holder_id, result: Result, profile, check_status, now
) -> Result:
    """Verify one credential of a presentation."""
    if is_enveloped(credential, "EnvelopedVerifiableCredential"):
        return Result(
            status=False,
            errors=[
                problem(
                    MALFORMED_VALUE_ERROR,
                    "enveloped verifiable credentials are not supported",
                )
            ],
        )
    if "proof" not in credential:
        return self_asserted(credential, holder_id, result)
    return await verify_credential(
        credential, profile=profile, check_status=check_status, now=now
    )


def self_asserted(credential: dict, holder_id, presentation_result: Result) -> Result:
    """A credential secured only by the presentation's proof.

    VCDM 4.13.1: "A verifiable presentation that includes a self-asserted
    verifiable credential, which is secured only using the same mechanism as
    the verifiable presentation, MUST include a holder property." The
    credential is self-asserted when its issuer is that holder; otherwise it
    is not secured ("MUST express information that is secured using a
    securing mechanism", 4.13).
    """
    issuer = credential.get("issuer")
    issuer_id = issuer.get("id") if isinstance(issuer, dict) else issuer
    if holder_id is None:
        detail = "a credential without a proof needs a holder on the presentation"
    elif issuer_id != holder_id:
        detail = "a credential without a proof is not issued by the holder"
    else:
        return Result(status=presentation_result.status, document=credential)
    return Result(
        status=False,
        errors=[ProblemError(PROOF_VERIFICATION_ERROR, detail).problem()],
    )
