"""The verifier service.

Spec: VCALM v1.0, 3.3 Verifying
https://www.w3.org/TR/vcalm/#verifying

Responses: a verified credential or presentation gives 200 with
``verified: true``. A failed verification gives 400 with the same result
body and ``verified: false``. VCALM 3.3.2 describes 200 for any completed
verification, but the VC Data Model 2.0 test suite requires an error
response for a presentation that does not verify, and the VCALM test suite
accepts either; 400 is listed for both endpoints.
"""

import json
import secrets

from aiohttp import web

from .....common.problems import PROOF_VERIFICATION_ERROR, problem
from ....vc_data_model.v2_0 import verification
from .. import http, instances
from ..http import BadRequest, handler, json_response

CHALLENGES = "challenge"

# VerifyCredentialOptions (oas.yaml), plus the extension option "checks"
# (VCALM 2.4: "Implementations MAY extend an options object"): which checks
# to run, as in earlier versions of this API
VERIFY_CREDENTIAL_OPTIONS = {
    "returnResults",
    "returnProblemDetails",
    "returnCredential",
    "checks",
}
# VerifyPresentationOptions (oas.yaml), plus "checks"
VERIFY_PRESENTATION_OPTIONS = {"challenge", "domain", "returnPresentation", "checks"}
KNOWN_CHECKS = {"proof", "credentialStatus", "validFrom", "validUntil", "expiration"}


async def instance_of(request: web.Request) -> str:
    """The verifier instance id named in the path; 404 if there is none."""
    verifier_id = request.match_info["verifierId"]
    if await instances.find(http.store(request), "verifier", verifier_id) is None:
        raise BadRequest("no such verifier instance", status=404, title="Not Found")
    return verifier_id


def check_options(options: dict) -> None:
    """Check option value types."""
    for name in (
        "returnResults",
        "returnProblemDetails",
        "returnCredential",
        "returnPresentation",
    ):
        if name in options and not isinstance(options[name], bool):
            raise BadRequest(f"options.{name} is not a boolean")
    for name in ("challenge", "domain"):
        if name in options and not isinstance(options[name], str):
            raise BadRequest(f"options.{name} is not a string")
    if "checks" in options:
        checks = options["checks"]
        if not isinstance(checks, list) or not set(checks) <= KNOWN_CHECKS:
            raise BadRequest(
                f"options.checks is a list of: {', '.join(sorted(KNOWN_CHECKS))}"
            )


def status_checker(request: web.Request):
    """The credentialStatus check used by verification (Bitstring Status List).

    Status lists this server publishes are read from its store; others are
    fetched (public addresses only, unless allow_private_hosts is set).
    """
    from ....did_resolution.v1_0.methods.webvh_cache import fetch_text
    from ....vc_bitstring_status_list.v1_0 import algorithms
    from . import status

    config = http.config(request)
    profile = request.app.get(http.PROFILE_KEY)

    async def dereference(url: str) -> dict:
        local = await status.local_list(request, url)
        if local is not None:
            return local
        return json.loads(
            await fetch_text(
                url,
                config.max_fetch_bytes,
                allow_private_hosts=config.allow_private_hosts,
            )
        )

    async def verify(list_credential: dict):
        result = await verification.verify_credential(list_credential, profile=profile)
        return result.status, result.errors

    async def check(credential: dict):
        return await algorithms.check_credential_status(
            credential, dereference=dereference, verify=verify
        )

    return check


def credential_body(result: verification.Result, credential, options: dict) -> dict:
    """A VerificationResult (oas.yaml VerifyCredentialResult)."""
    body = {"verified": result.status, "problemDetails": result.errors + result.warnings}
    results = dict(result.results)
    if results:
        body["results"] = results
    if options.get("returnCredential"):
        body["credential"] = credential
    return body


@handler
async def verify_credential(request: web.Request) -> web.Response:
    """Verify a credential.

    POST /verifiers/{verifierId}/credentials/verify
    Spec: 3.3.1 Verify Credential
    https://www.w3.org/TR/vcalm/#verify-credential
    """
    await instance_of(request)
    body = await http.read_json(request)
    http.only_keys(body, {"verifiableCredential", "options"}, "the request body")
    if "verifiableCredential" not in body:
        raise BadRequest("the request body has no verifiableCredential")
    options = http.options_of(body, VERIFY_CREDENTIAL_OPTIONS)
    check_options(options)
    credential = body["verifiableCredential"]
    result = await verification.verify_credential(
        credential,
        profile=request.app.get(http.PROFILE_KEY),
        check_status=status_checker(request),
    )
    return json_response(
        credential_body(result, credential, options), 200 if result.status else 400
    )


@handler
async def verify_presentation(request: web.Request) -> web.Response:
    """Verify a presentation.

    POST /verifiers/{verifierId}/presentations/verify
    Spec: 3.3.2 Verify Presentation
    https://www.w3.org/TR/vcalm/#verify-presentation
    """
    await instance_of(request)
    body = await http.read_json(request)
    http.only_keys(
        body, {"verifiablePresentation", "presentation", "options"}, "the request body"
    )
    options = http.options_of(body, VERIFY_PRESENTATION_OPTIONS)
    check_options(options)
    if "verifiablePresentation" in body:
        presentation = body["verifiablePresentation"]
        result, credentials = await verification.verify_presentation(
            presentation,
            challenge=options.get("challenge"),
            domain=options.get("domain"),
            profile=request.app.get(http.PROFILE_KEY),
            check_status=status_checker(request),
        )
        await count_challenge(request, options.get("challenge"), result)
    elif "presentation" in body:
        # An unsecured presentation: only its credentials are verified
        presentation = body["presentation"]
        result, credentials = await verify_unsecured(request, presentation)
    else:
        raise BadRequest("the request body has no verifiablePresentation")
    response = {
        "verified": result.status,
        "problemDetails": result.errors + result.warnings,
        "results": {
            "presentation": {
                k: v
                for k, v in result.results.items()
                if k in ("challenge", "domain", "holder", "proof")
            },
            "credentials": [credential_body(r, None, {}) for r in credentials],
        },
    }
    if options.get("returnPresentation"):
        # "If true, then the verified presentation MUST be returned."
        response["verifiablePresentation"] = presentation
    return json_response(response, 200 if result.status else 400)


async def verify_unsecured(request: web.Request, presentation):
    """Verify the credentials of an unsecured presentation."""
    from ....vc_data_model.versions import presentation_problems

    malformed = presentation_problems(presentation)
    if malformed:
        return verification.Result(status=False, errors=malformed), []
    result = verification.Result(status=True, document=presentation)
    credentials = []
    for credential in verification.as_list(presentation.get("verifiableCredential", [])):
        outcome = await verification.verify_credential(
            credential,
            profile=request.app.get(http.PROFILE_KEY),
            check_status=status_checker(request),
        )
        credentials.append(outcome)
        result.status = result.status and outcome.status
    return result, credentials


async def count_challenge(request: web.Request, challenge, result) -> None:
    """Count uses of a challenge this verifier created (3.3.3).

    "The instance should create a challenge for use during verification, and
    track the number of times the challenge has been passed to verification
    endpoints as options.challenge."
    """
    if challenge is None:
        return
    store = http.store(request)
    record = await store.get(CHALLENGES, challenge)
    if record is None:
        return
    record["uses"] = record.get("uses", 0) + 1
    await store.put(CHALLENGES, challenge, record)
    if record["uses"] > 1:
        result.status = False
        result.errors.append(
            problem(PROOF_VERIFICATION_ERROR, "the challenge was already used")
        )


@handler
async def create_challenge(request: web.Request) -> web.Response:
    """Create a challenge.

    POST /verifiers/{verifierId}/challenges
    Spec: 3.3.3 Create Challenge
    https://www.w3.org/TR/vcalm/#create-challenge
    """
    await instance_of(request)
    body = await http.read_json(request, allow_empty=True)
    # "Passing an empty body to this endpoint creates and returns a challenge"
    if body:
        raise BadRequest("the request body is not empty")
    challenge = secrets.token_urlsafe(16)
    await http.store(request).put(CHALLENGES, challenge, {"uses": 0})
    return json_response({"challenge": challenge})
