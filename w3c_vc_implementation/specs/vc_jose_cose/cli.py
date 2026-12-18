"""Command line issuer and verifier for VC JOSE COSE.

Implements the interface of the W3C VC JOSE COSE test suite
(https://github.com/w3c/vc-jose-cose-test-suite):

    python -m w3c_vc_implementation.specs.vc_jose_cose.cli issue|verify \
        --input FILE --key FILE --feature FEATURE [--sd JSON] --output FILE

FEATURE is credential_jose, credential_sdjwt, credential_cose,
presentation_jose, presentation_sdjwt or presentation_cose. --key is a
verification method of type JsonWebKey (publicKeyJwk, and secretKeyJwk to
issue). --sd is a JSON array of the paths to make selectively disclosable.

The output file is {"result": "success" | "failure", "data": ...}: on issue,
the secured token (COSE as base64); on verify, the verified document, or
the errors.
"""

import argparse
import base64
import json
import sys
from pathlib import Path

from .v1_0 import media_types
from .v1_0.cose import secure_with_cose, verify_cose
from .v1_0.jose import secure_with_jose, verify_jose
from .v1_0.keys import read_verification_method
from .v1_0.sd_jwt import secure_with_sd_jwt, verify_sd_jwt
from .v1_0.validation import SecuringError

FEATURES = {
    f"{kind}_{name}": (mechanism, kind)
    for kind in (media_types.CREDENTIAL, media_types.PRESENTATION)
    for name, mechanism in (
        ("jose", media_types.JOSE),
        ("sdjwt", media_types.SD_JWT),
        ("cose", media_types.COSE),
    )
}


def issue(text: str, key_path: str, mechanism: str, kind: str, paths: list) -> str:
    """Secure the document in text; return the token as text."""
    method = read_verification_method(key_path)
    if method.private_jwk is None:
        raise SecuringError("the key file has no secretKeyJwk")
    try:
        document = json.loads(text)
    except ValueError as error:
        raise SecuringError(f"the input is not JSON: {error}") from error
    if not isinstance(document, dict):
        raise SecuringError("the input is not a JSON object")
    if mechanism == media_types.JOSE:
        return secure_with_jose(document, method, kind)
    if mechanism == media_types.SD_JWT:
        return secure_with_sd_jwt(document, method, kind, paths)
    return base64.b64encode(secure_with_cose(document, method, kind)).decode("ascii")


def verify(text: str, key_path: str, mechanism: str, kind: str):
    """Verify the token in text against the key file."""
    candidates = [read_verification_method(key_path)]
    token = text.strip()
    if mechanism == media_types.JOSE:
        return verify_jose(token, candidates, kind)
    if mechanism == media_types.SD_JWT:
        return verify_sd_jwt(token, candidates, kind)
    return verify_cose(token, candidates, kind)


def run(args) -> dict:
    """Run one command; return the output object."""
    mechanism, kind = FEATURES[args.feature]
    text = Path(args.input).read_text(encoding="utf-8")
    if args.command == "issue":
        paths = json.loads(args.sd) if args.sd else []
        if not isinstance(paths, list):
            raise SecuringError("--sd is not a JSON array")
        return {
            "result": "success",
            "data": issue(text, args.key, mechanism, kind, paths),
        }
    result = verify(text, args.key, mechanism, kind)
    if not result.verified:
        return {"result": "failure", "data": {"errors": result.errors}}
    return {"result": "success", "data": result.document}


def parser() -> argparse.ArgumentParser:
    """The command line parser."""
    parse = argparse.ArgumentParser(
        prog="vc-jose-cose", description=__doc__.splitlines()[0]
    )
    parse.add_argument("command", choices=("issue", "verify"))
    parse.add_argument("--input", required=True)
    parse.add_argument("--key", required=True)
    parse.add_argument("--feature", required=True, choices=sorted(FEATURES))
    parse.add_argument("--sd", help="JSON array of disclosure paths (issue only)")
    parse.add_argument("--output", required=True)
    return parse


def main(argv=None) -> int:
    """Run the command line; write the output file."""
    args = parser().parse_args(argv)
    try:
        output = run(args)
    except (SecuringError, ValueError, OSError) as error:
        output = {"result": "failure", "data": {"errors": [str(error)]}}
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"result": output["result"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
