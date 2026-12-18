"""Encrypted presentation responses (VCALM 3.4.1 acceptedEncryption).

Spec: VCALM v1.0, 3.4.1 Verifiable Presentation Request, acceptedEncryption:
"When encrypting, the holder expresses the result as an
EnvelopedVerifiablePresentation ... whose id is a data: URL [RFC2397] with
media type application/jwt carrying a JSON Web Encryption [RFC7516] compact
serialization."

A step asks for encryption with the step field ``acceptedEncryption``
(``{"required": true|false}``), an extension of this implementation: VCALM
defines no step field for it. The workflow service makes one P-256 key per
exchange; the request carries its public JWK, and the private key stays in
the exchange record and is never returned.
"""

import json
import secrets

from jwcrypto import jwe, jwk
from jwcrypto.common import JWException

JWT_DATA_URL = "data:application/jwt,"
ENVELOPED_PRESENTATION = "EnvelopedVerifiablePresentation"
# Key agreement and content encryption algorithms accepted for responses
ALGORITHMS = ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW", "A128GCM", "A256GCM"]


class DecryptionError(Exception):
    """An encrypted response that cannot be read."""


def new_key() -> dict:
    """A new P-256 key for encryption to this exchange, as a private JWK."""
    key = jwk.JWK.generate(kty="EC", crv="P-256", kid=f"urn:uuid:{secrets.token_hex(16)}")
    return json.loads(key.export_private())


def public_jwk(private: dict) -> dict:
    """The public JWK of a private one, marked for encryption (``use: enc``)."""
    key = jwk.JWK(**private)
    public = json.loads(key.export_public())
    public["use"] = "enc"
    public["alg"] = "ECDH-ES"
    return public


def is_encrypted(presentation) -> bool:
    """An EnvelopedVerifiablePresentation carrying a JWE in a data: URL."""
    return (
        isinstance(presentation, dict)
        and ENVELOPED_PRESENTATION
        in (
            presentation.get("type")
            if isinstance(presentation.get("type"), list)
            else [presentation.get("type")]
        )
        and isinstance(presentation.get("id"), str)
        and presentation["id"].startswith(JWT_DATA_URL)
        and presentation["id"][len(JWT_DATA_URL) :].count(".") == 4
    )


def decrypt_presentation(presentation: dict, private: dict) -> dict:
    """The presentation inside an encrypted EnvelopedVerifiablePresentation."""
    token = presentation["id"][len(JWT_DATA_URL) :]
    try:
        message = jwe.JWE()
        message.allowed_algs = ALGORITHMS
        message.deserialize(token, key=jwk.JWK(**private))
        payload = json.loads(message.payload)
    except (JWException, ValueError, TypeError) as error:
        raise DecryptionError(f"the JWE could not be decrypted: {error}") from error
    if not isinstance(payload, dict):
        raise DecryptionError("the decrypted payload is not a JSON object")
    return payload
