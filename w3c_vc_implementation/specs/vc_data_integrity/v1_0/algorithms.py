"""Algorithms for adding and verifying data integrity proofs.

Spec: VC Data Integrity 1.0, 4. Algorithms
https://www.w3.org/TR/vc-data-integrity/#algorithms
"""

import copy
import json
import re

from pyld.jsonld import JsonLdError

from ....common import jsonld
from ....common.problems import (
    INVALID_CHALLENGE_ERROR,
    INVALID_DOMAIN_ERROR,
    PARSING_ERROR,
    PROOF_GENERATION_ERROR,
    PROOF_VERIFICATION_ERROR,
    ProblemError,
    problem,
)
from .models import (
    DATA_INTEGRITY_PROOF,
    Cryptosuite,
    CryptosuiteResult,
    Signer,
    VerificationResult,
)

# Cryptosuite name -> factory, registered by cryptosuite specs
CRYPTOSUITES: dict[str, Cryptosuite] = {}
# Proof type -> suite, for suites whose proofs are not DataIntegrityProof
# (such as Ed25519Signature2020) and so carry no cryptosuite name
PROOF_TYPES: dict[str, Cryptosuite] = {}

# [XMLSCHEMA11-2] dateTime: the timezone is optional. 2.1 Proofs requires a
# dateTimeStamp (with timezone) but lets processors read values without one
# as UTC, so both forms are accepted.
DATETIME = re.compile(
    r"-?(?:[1-9][0-9]{3,}|0[0-9]{3})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?|24:00:00(?:\.0+)?)"
    r"(?:Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00))?"
)
DATETIME_STAMP = re.compile(DATETIME.pattern[: -len(")?")] + ")")


def register(cryptosuite: Cryptosuite) -> None:
    """Register a cryptosuite under its name.

    A suite with a ``proof_type`` other than DataIntegrityProof is also
    registered under that proof type. Registering the same instance again
    does nothing; a different suite under a name or proof type already
    taken raises ValueError, so one suite cannot silently replace another.
    """
    proof_type = proof_type_of(cryptosuite)
    registered = CRYPTOSUITES.get(cryptosuite.name)
    if registered is not None and registered is not cryptosuite:
        raise ValueError(f"cryptosuite {cryptosuite.name!r} is already registered")
    if proof_type != DATA_INTEGRITY_PROOF:
        registered = PROOF_TYPES.get(proof_type)
        if registered is not None and registered is not cryptosuite:
            raise ValueError(f"proof type {proof_type!r} is already registered")
    CRYPTOSUITES[cryptosuite.name] = cryptosuite
    if proof_type != DATA_INTEGRITY_PROOF:
        PROOF_TYPES[proof_type] = cryptosuite


def proof_type_of(cryptosuite: Cryptosuite) -> str:
    """The proof type a suite creates: DataIntegrityProof unless it says otherwise."""
    return getattr(cryptosuite, "proof_type", DATA_INTEGRITY_PROOF)


def instantiate_cryptosuite(options: dict) -> Cryptosuite | None:
    """The cryptosuite instance for proof options, or None.

    Cryptosuite specs define this per suite (for example VC DI EdDSA 3.1
    Instantiate Cryptosuite): for a DataIntegrityProof, the suite named by
    options.cryptosuite. A suite with its own proof type (such as
    Ed25519Signature2020, VC DI EdDSA Appendix A) is found by options.type.
    """
    if not isinstance(options, dict):
        return None
    if options.get("type") == DATA_INTEGRITY_PROOF:
        cryptosuite = CRYPTOSUITES.get(options.get("cryptosuite"))
        if cryptosuite is None or proof_type_of(cryptosuite) != DATA_INTEGRITY_PROOF:
            return None
        return cryptosuite
    proof_type = options.get("type")
    return PROOF_TYPES.get(proof_type) if isinstance(proof_type, str) else None


def proof_options(cryptosuite: Cryptosuite, **values) -> dict:
    """Proof options for a suite.

    Its proof type, its cryptosuite name for a DataIntegrityProof, then the
    given values (created, verificationMethod and so on).
    """
    proof_type = proof_type_of(cryptosuite)
    options = {"type": proof_type}
    if proof_type == DATA_INTEGRITY_PROOF:
        options["cryptosuite"] = cryptosuite.name
    return {**options, **values}


# 2.4.2: the context to inject for DataIntegrityProof, and its type's IRI
DATA_INTEGRITY_CONTEXT = jsonld.DATA_INTEGRITY_V2
DATA_INTEGRITY_PROOF_IRI = "https://w3id.org/security#DataIntegrityProof"


def inject_context(document: dict, cryptosuite: Cryptosuite) -> dict:
    """The document with the suite's context appended, if it needs it.

    Spec: VC Data Integrity 1.0, 2.4.2 Context Injection
    https://www.w3.org/TR/vc-data-integrity/#context-injection

    "if the Data Integrity terms used in the document are not mapped by
    existing values in the `@context` property, implementations SHOULD
    inject or append an `@context` property with a value of
    `https://w3id.org/security/data-integrity/v2` or one or more contexts
    with at least the same declarations, such as the Verifiable Credential
    Data Model v2.0 context". For a DataIntegrityProof that is
    data-integrity/v2 (a VC Data Model v2.0 document already maps it; a v1.1
    one may not); a suite with its own proof type names its ``context`` and
    the IRI of that type (``proof_type_iri``). The check expands the proof
    type with the document's contexts, so a context already mapping it is
    enough.
    """
    if proof_type_of(cryptosuite) == DATA_INTEGRITY_PROOF:
        context, iri = DATA_INTEGRITY_CONTEXT, DATA_INTEGRITY_PROOF_IRI
    else:
        context = getattr(cryptosuite, "context", None)
        iri = getattr(cryptosuite, "proof_type_iri", None)
    if not context or not iri or "@context" not in document:
        return document
    current = document["@context"]
    contexts = current if isinstance(current, list) else [current]
    if context in contexts or maps_type(contexts, proof_type_of(cryptosuite), iri):
        return document
    return {**document, "@context": [*contexts, context]}


def maps_type(contexts: list, term: str, iri: str) -> bool:
    """Whether the contexts map a type term to the IRI."""
    try:
        expanded = jsonld.expand({"@context": contexts, "@type": term}, safe=False)
    except (JsonLdError, KeyError, TypeError, ValueError):
        # A context that cannot be read maps nothing
        return False
    return bool(expanded) and iri in expanded[0].get("@type", [])


def is_datetime(value) -> bool:
    """Whether a value is an [XMLSCHEMA11-2] dateTime string."""
    return isinstance(value, str) and DATETIME.fullmatch(value) is not None


async def add_proof(
    input_document: dict, cryptosuite: Cryptosuite, options: dict, signer: Signer
) -> dict:
    """Add a proof to an input document.

    Spec: 4.2 Add Proof
    https://www.w3.org/TR/vc-data-integrity/#add-proof
    """
    # 1: createProof; its errors propagate
    proof = await cryptosuite.create_proof(input_document, options, signer)
    # 2: type, verificationMethod and proofPurpose are set
    for name in ("type", "verificationMethod", "proofPurpose"):
        if not proof.get(name):
            raise ProblemError(PROOF_GENERATION_ERROR, f"proof.{name} is not set")
    # 3: options.domain equals proof.domain
    if options.get("domain") is not None and options["domain"] != proof.get("domain"):
        raise ProblemError(PROOF_GENERATION_ERROR, "proof.domain is not options.domain")
    # 4: options.challenge equals proof.challenge
    if options.get("challenge") is not None and options["challenge"] != proof.get(
        "challenge"
    ):
        raise ProblemError(
            PROOF_GENERATION_ERROR, "proof.challenge is not options.challenge"
        )
    # 5, 6: a copy of the input document with the proof
    secured_document = copy.deepcopy(input_document)
    secured_document["proof"] = proof
    # 7
    return secured_document


async def add_proof_set_chain(
    secured_document: dict, cryptosuite: Cryptosuite, options: dict, signer: Signer
) -> dict:
    """Add a proof to a proof set or proof chain.

    Spec: 4.3 Add Proof Set/Chain
    https://www.w3.org/TR/vc-data-integrity/#add-proof-set-chain
    """
    # 1: allProofs
    proof = secured_document.get("proof")
    all_proofs = (
        copy.deepcopy(proof)
        if isinstance(proof, list)
        else ([copy.deepcopy(proof)] if isinstance(proof, dict) else [])
    )
    # 2: inputDocument without proof; output is a copy
    input_document = {
        k: v for k, v in copy.deepcopy(secured_document).items() if k != "proof"
    }
    output = copy.deepcopy(input_document)
    # 3-5: matchingProofs from options.previousProof
    matching_proofs = match_previous_proofs(
        options.get("previousProof"), all_proofs, PROOF_GENERATION_ERROR
    )
    # 6: bind the matching proofs to the document. With no previousProof the
    # list is empty; it is left out rather than set to [], as other
    # implementations do, so eddsa-jcs-2022 proof sets interoperate (an empty
    # list adds no RDF statements, so RDFC proofs are the same either way)
    if matching_proofs:
        input_document["proof"] = matching_proofs
    # 7: steps 1-6 of 4.2 Add Proof
    secured = await add_proof(input_document, cryptosuite, options, signer)
    all_proofs.append(secured["proof"])
    # 8, 9
    output["proof"] = all_proofs
    return output


def match_previous_proofs(previous_proof, all_proofs: list, error_type: str) -> list:
    """The proofs a previousProof value names (4.3 steps 3-5, 4.5 step 3.2)."""
    if previous_proof is None:
        return []
    ids = [previous_proof] if isinstance(previous_proof, str) else previous_proof
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise ProblemError(
            error_type, "previousProof is not a string or a list of strings"
        )
    matching = []
    for proof_id in ids:
        found = [p for p in all_proofs if isinstance(p, dict) and p.get("id") == proof_id]
        if not found:
            raise ProblemError(error_type, f"no proof with id {proof_id!r}")
        matching.extend(found)
    return matching


async def verify_proof(
    media_type: str,
    document_bytes: bytes | str | dict,
    *,
    expected_proof_purpose: str | None = None,
    domain: set[str] | None = None,
    challenge: str | None = None,
    profile=None,
) -> VerificationResult:
    """Verify the proof, or every proof of a proof set or chain, on a document.

    A document whose proof is a list is verified with 4.5 Verify Proof Sets
    and Chains; steps 4 to 8 of 4.4 apply to each proof.

    Spec: 4.4 Verify Proof
    https://www.w3.org/TR/vc-data-integrity/#verify-proof
    """
    # 1: parse JSON bytes
    try:
        secured_document = (
            document_bytes
            if isinstance(document_bytes, dict)
            else json.loads(document_bytes)
        )
    except (TypeError, ValueError) as error:
        return failure(problem(PARSING_ERROR, f"not JSON: {error}"))
    proof = secured_document.get("proof") if isinstance(secured_document, dict) else None
    # 2: the document and its proof are maps (4.5 for a list of proofs)
    if isinstance(proof, list) and proof and all(isinstance(p, dict) for p in proof):
        return await verify_proof_sets_and_chains(
            secured_document,
            media_type=media_type,
            expected_proof_purpose=expected_proof_purpose,
            domain=domain,
            challenge=challenge,
            profile=profile,
        )
    if not isinstance(secured_document, dict) or not isinstance(proof, dict):
        return failure(problem(PARSING_ERROR, "the document or its proof is not a map"))
    result = await verify_one(
        {k: v for k, v in secured_document.items() if k != "proof"},
        proof,
        expected_proof_purpose=expected_proof_purpose,
        domain=domain,
        challenge=challenge,
        profile=profile,
    )
    # 9
    return VerificationResult(
        verified=result.verified,
        verified_document=result.verified_document if result.verified else None,
        media_type=media_type if result.verified else None,
        errors=result.errors,
        proofs=[{"verified": result.verified, "input": proof}],
    )


async def verify_one(
    unsecured_document: dict,
    proof: dict,
    *,
    expected_proof_purpose: str | None,
    domain: set[str] | None,
    challenge: str | None,
    profile=None,
) -> CryptosuiteResult:
    """Steps 3 to 8 of 4.4 Verify Proof for one proof of a document."""
    try:
        check_proof(proof, expected_proof_purpose, domain, challenge)
        cryptosuite = instantiate_cryptosuite(proof)
        if cryptosuite is None:
            raise ProblemError(
                PROOF_VERIFICATION_ERROR,
                f"unsupported proof type {proof.get('type')!r} or cryptosuite "
                f"{proof.get('cryptosuite')!r}",
            )
        # 8: cryptosuite.verifyProof. The document is passed without the
        # proof being verified (it holds the matched previous proofs, if any)
        return await cryptosuite.verify_proof(unsecured_document, proof, profile=profile)
    except ProblemError as error:
        return CryptosuiteResult(verified=False, errors=[error.problem()])


def check_proof(proof: dict, expected_proof_purpose, domain, challenge) -> None:
    """Steps 3 to 7 of 4.4 Verify Proof: raise ProblemError on a mismatch."""
    # 3, 4: type, verificationMethod and proofPurpose exist
    for name in ("type", "verificationMethod", "proofPurpose"):
        if proof.get(name) is None:
            raise ProblemError(PROOF_VERIFICATION_ERROR, f"proof.{name} is missing")
    # 2.1 Proofs: created and expires are dateTimeStamp strings
    for name in ("created", "expires"):
        if name in proof and not is_datetime(proof[name]):
            raise ProblemError(
                PROOF_VERIFICATION_ERROR,
                f"proof.{name} is not an [XMLSCHEMA11-2] dateTimeStamp",
            )
    # 5: expected proof purpose
    if expected_proof_purpose is not None and (
        proof["proofPurpose"] != expected_proof_purpose
    ):
        raise ProblemError(
            PROOF_VERIFICATION_ERROR,
            f"proofPurpose {proof['proofPurpose']!r} is not {expected_proof_purpose!r}",
        )
    # 6: domain, a set of strings (a single string is a set of one)
    if domain is not None and as_set(domain) != as_set(proof.get("domain")):
        raise ProblemError(INVALID_DOMAIN_ERROR, "proof.domain does not match the domain")
    # 7: challenge
    if challenge is not None and proof.get("challenge") != challenge:
        raise ProblemError(
            INVALID_CHALLENGE_ERROR, "proof.challenge does not match the challenge"
        )


def as_set(value) -> set:
    """A string or a list of strings as a set."""
    if value is None:
        return set()
    return {value} if isinstance(value, str) else set(value)


async def verify_proof_sets_and_chains(
    secured_document: dict,
    *,
    media_type: str | None = None,
    expected_proof_purpose: str | None = None,
    domain: set[str] | None = None,
    challenge: str | None = None,
    profile=None,
) -> VerificationResult:
    """Verify every proof in a proof set or proof chain.

    Spec: 4.5 Verify Proof Sets and Chains
    https://www.w3.org/TR/vc-data-integrity/#verify-proof-sets-and-chains
    """
    # 1, 2
    all_proofs = secured_document["proof"]
    verification_results = []
    errors = []
    # 3: each proof, with the proofs its previousProof names
    for proof in all_proofs:
        try:
            matching_proofs = match_previous_proofs(
                proof.get("previousProof"), all_proofs, PROOF_VERIFICATION_ERROR
            )
        except ProblemError as error:
            verification_results.append(
                (proof, CryptosuiteResult(verified=False, errors=[error.problem()]))
            )
            continue
        input_document = {k: v for k, v in secured_document.items() if k != "proof"}
        # empty matchingProofs left out, as in add_proof_set_chain
        if matching_proofs:
            input_document["proof"] = matching_proofs
        result = await verify_one(
            input_document,
            proof,
            expected_proof_purpose=expected_proof_purpose,
            domain=domain,
            challenge=challenge,
            profile=profile,
        )
        if result.verified:
            # the verified document of a chained proof carries the matched
            # proofs; the combined document is the input without proofs
            result.verified_document = {
                k: v for k, v in secured_document.items() if k != "proof"
            }
        verification_results.append((proof, result))
    # 4-6: combined result. A proof whose previous proofs do not verify does
    # not verify either (2.1 previousProof: "all of which MUST also verify").
    verified = bool(verification_results) and all(
        r.verified for _, r in verification_results
    )
    document = None
    for _, result in verification_results:
        errors.extend(result.errors)
        if result.verified:
            document = result.verified_document
    return VerificationResult(
        verified=verified,
        verified_document=document if verified else None,
        media_type=media_type if verified else None,
        errors=errors,
        proofs=[{"verified": r.verified, "input": p} for p, r in verification_results],
    )


def failure(error: dict) -> VerificationResult:
    """A failed verification result with one error."""
    return VerificationResult(verified=False, errors=[error])
