# acapy-w3c

An [ACA-Py](https://github.com/openwallet-foundation/acapy) plugin that
implements W3C specifications: DID Resolution and the Verifiable
Credentials family.

> **Status:** DID Resolution is implemented for did:key, did:jwk, did:web
> and did:webvh (`GET
> /1.0/identifiers/{did}`). The resolver page is a separate app,
> [`controllers/did-resolver`](controllers/did-resolver/README.md). Every
> other specification is still a stub.

## Description

The plugin implements W3C specifications directly from their text. It does
not wrap ACA-Py's own implementations. For example, DID Resolution has its
own resolution algorithm and DID method drivers, and it does not use ACA-Py's
`DIDResolver`. ACA-Py's resolver keeps working as before.

The W3C endpoints run on a public HTTP server on their own port. This is
separate from the ACA-Py admin API, so clients do not need the admin API key.

### Specifications

| Specification | Version | Status | Package | Endpoint |
|---|---|---|---|---|
| [DID Resolution](https://www.w3.org/TR/did-resolution/) | v1.0 | Candidate Recommendation Draft, 2026-11-30 | `did_resolution` | `GET /1.0/identifiers/{did}` |
| [Verifiable Credentials Data Model](https://www.w3.org/TR/vc-data-model-2.0/) | v2.0 | Recommendation, 2025-05-15 | `vc_data_model` | none |
| [Verifiable Credentials Data Model](https://www.w3.org/TR/vc-data-model-1.1/) | v1.1 | Recommendation, 2022-03-03 | `vc_data_model` (`v1_1`) | none: accepted by the VCALM issuer and verifier (see [VC 1.1 credentials](#vc-11-credentials)) |
| [VC Data Integrity](https://www.w3.org/TR/vc-data-integrity/) | 1.0 | Recommendation, 2025-05-15 | `vc_data_integrity` | none |
| [Bitstring Status List](https://www.w3.org/TR/vc-bitstring-status-list/) | v1.0 | Recommendation, 2025-05-15 | `vc_bitstring_status_list` | none |
| [Recognized Entities](https://www.w3.org/TR/vc-recognized-entities/) | v1.0 | Working Draft, 2026-12-09 | `vc_recognized_entities` | none |
| [VC Rendering Methods](https://www.w3.org/TR/vc-render-method/) | v1.0 | Working Draft, 2026-12-01 | `vc_render_method` | none |
| [VC Barcodes](https://www.w3.org/TR/vc-barcodes/) | v1.0 | Working Draft, 2026-11-30 | `vc_barcodes` | none |
| [Securing VCs using JOSE and COSE](https://www.w3.org/TR/vc-jose-cose/) | v1.0 | Recommendation, 2026-10-13 | `vc_jose_cose` | none: library and command line (see [VC JOSE COSE](#vc-jose-cose)) |
| [Data Integrity EdDSA Cryptosuites](https://www.w3.org/TR/vc-di-eddsa/) | v1.0 | Recommendation, 2025-05-15 | `vc_di_eddsa` | none (`eddsa-rdfc-2022`, `eddsa-jcs-2022` and `Ed25519Signature2020`, used by the VCALM issuer and verifier) |
| [Data Integrity ECDSA Cryptosuites](https://www.w3.org/TR/vc-di-ecdsa/) | v1.0 | Recommendation, 2025-05-15 | `vc_di_ecdsa` | none (`ecdsa-rdfc-2019`, `ecdsa-jcs-2019` and `ecdsa-sd-2023`, used by the VCALM issuer and verifier) |
| [Data Integrity BBS Cryptosuites](https://www.w3.org/TR/vc-di-bbs/) | v1.0 | Candidate Recommendation Draft, 2026-09-10 | `vc_di_bbs` | none |
| [Quantum-Resistant Cryptosuites](https://www.w3.org/TR/vc-di-quantum-resistant/) | v1.0 | First Public Working Draft, 2026-06-16 | `vc_di_quantum_resistant` | none |
| [VC Forgery Defense](https://www.w3.org/TR/vc-forgery-defense/) | v1.0 | Working Draft, 2026-08-25 | `vc_forgery_defense` | none |
| [VCALM](https://www.w3.org/TR/vcalm/) | v1.0 | Working Draft, 2026-12-07 | `vcalm` | issuer, verifier, holder, status and workflow services, interaction URLs (see [VCALM endpoints](#vcalm-endpoints)) |

Packages are under `acapy_w3c.specs`. Each records the version and draft it
follows in its `SPEC` metadata.

Supported DID methods for DID Resolution:

| Method | Spec |
|---|---|
| `did:key` | [did:key method](https://w3c-ccg.github.io/did-key-spec/). Key types: Ed25519 (with derived X25519 key agreement), X25519, Ed448, P-256, P-384, P-521, secp256k1, ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128s and BLS12-381 G2. Post-quantum keys use the form from [did-key-spec PR #78](https://github.com/w3c-ccg/did-key-spec/pull/78) (still open): base64url multibase (`u`) and the `#vm` fragment; a `z` form PQ DID is rejected as invalidDid. |
| `did:jwk` | [did:jwk method](https://github.com/quartzjer/did-jwk/blob/main/spec.md). The JWK is decoded from strict unpadded base64url and must have `kty`; a JWK with private key members (`d`, `k`, RSA private members, `priv`) is `INVALID_DID`. `use: "sig"` leaves out `keyAgreement`; `use: "enc"` gives `keyAgreement` only. |
| `did:web` | [did:web method](https://w3c-ccg.github.io/did-method-web/). Fetches `did.json` over HTTPS through the same cache as did:webvh. A document whose `id` is not the DID is `INVALID_DID_DOCUMENT`; a missing document is `NOT_FOUND`. Only the `accept` option is supported. |
| `did:webvh` | [did:webvh method](https://identity.foundation/didwebvh/) v1.0, through [didwebvh-py](https://github.com/decentralized-identity/didwebvh-py). Logs of earlier method versions (such as `did:webvh:0.5`) are answered with `INVALID_DID`. |

did:webvh resolution fetches the DID's log (`did.jsonl`) and, when the DID
uses witnesses, its witness file. Fetched files are cached in the agent's
wallet (Askar), so repeated resolutions of a DID, for any version, reuse one
fetch. A file is kept for the DID's `ttl` parameter, at most
`cache_max_ttl`; a failed fetch is kept for `cache_negative_ttl`.
Concurrent requests for one file share a fetch. The `noCache=true` option is
refused with `FEATURE_NOT_SUPPORTED`, as DID Resolution allows for resolvers
that do not let clients bypass their cache.

DID files (did:web and did:webvh) are fetched only from public addresses:
a host that resolves to a loopback, private, link-local or other non-public
address is refused, and the connection is made to the address that was
checked. Redirects are not followed. Both failures are answered with
`NOT_FOUND`. Set `allow_private_hosts` to fetch from private hosts in a
test setup.

## Configuration

Load every specification:

```sh
aca-py start --plugin acapy_w3c ...
```

Or load a single one:

```sh
aca-py start --plugin acapy_w3c.specs.did_resolution ...
```

The public server reads its settings from the `acapy_w3c` section of
`--plugin-config`, or from `--plugin-config-value`. Environment variables
are the fallback.

| Setting | Environment variable | Description |
|---|---|---|
| `host` | `ACAPY_W3C_HOST` | Interface the public server listens on |
| `port` | `ACAPY_W3C_PORT` | Port the public server listens on (default `8080`) |
| `tls_cert` | `ACAPY_W3C_TLS_CERT` | PEM certificate chain; with `tls_key`, the server serves HTTPS |
| `tls_key` | `ACAPY_W3C_TLS_KEY` | PEM private key of `tls_cert` |
| `cache_max_ttl` | `ACAPY_W3C_CACHE_MAX_TTL` | Longest time a fetched file stays cached, in seconds (default `3600`) |
| `cache_negative_ttl` | `ACAPY_W3C_CACHE_NEGATIVE_TTL` | How long a failed fetch stays cached, in seconds (default `60`) |
| `cache_max_entries` | `ACAPY_W3C_CACHE_MAX_ENTRIES` | Most cached files kept (default `1000`) |
| `max_fetch_bytes` | `ACAPY_W3C_MAX_FETCH_BYTES` | Largest file fetched, in bytes (default 5 MiB) |
| `allow_private_hosts` | `ACAPY_W3C_ALLOW_PRIVATE_HOSTS` | Also fetch DID files from loopback, private and other non-public addresses (default `false`; for local testing only) |
| `ui_accent` | `ACAPY_W3C_UI_ACCENT` | Brand color of the dashboard page, as `#rrggbb`; every tint is derived from it |

Without `tls_cert` and `tls_key` the server serves plain HTTP. The DID
Resolution HTTPS binding requires TLS (9.1), so terminate TLS in front of
it, or set both.

```yaml
# --plugin-config plugin-config.yml
acapy_w3c:
  host: 0.0.0.0
  port: 8080
  # tls_cert: /path/to/cert.pem
  # tls_key: /path/to/key.pem
```

All specifications share one server and one configuration section.

## Controllers

The user interfaces are ACA-Py controllers: standalone apps under
`controllers/`, each with its own `pyproject.toml`, tests and Dockerfile.
They talk to the agent over HTTP and import nothing from the plugin.

- [`controllers/did-resolver`](controllers/did-resolver/README.md): a DID
  resolver page. It forwards `GET /1.0/identifiers/{did}` to the agent and
  shows the result. `GET /{did}` with `Accept: application/did-resolution`
  is a shortcut for the same request. Run it beside the agent with
  `AGENT_URL` set to the agent's acapy_w3c public server.
- [`controllers/admin-console`](controllers/admin-console/README.md): a VCALM
  coordinator. It serves the console page, interaction URLs and callback
  URLs, keeps an index of the agent's records from the admin list endpoints
  (`/w3c/vcalm/*`), and acts on the agent's VCALM API with its own token.
  Test suites, wallets and verifiers call the agent directly.

## Design

### Layout

```
acapy_w3c/
  __init__.py               setup(): sets up every spec
  common/                   code shared by every spec
    config.py               acapy_w3c settings and ACAPY_W3C_* variables
    server.py               public aiohttp server
    models.py               base pydantic model (camelCase JSON aliases)
    jsonld.py               JSON-LD document loader
  specs/
    did_resolution/
      __init__.py           setup(): sets up the current version
      v1_0/
        __init__.py         SPEC metadata, setup() for v1.0
        routes.py           9.1 HTTP(S) Binding
        resolver.py         4. DID Resolution, 4.4 DID Resolution Algorithm
        dereferencer.py     5. DID URL Dereferencing (stub, not implemented)
        models.py           4.1-4.3, 7, 8: pydantic models
        methods/
          key.py            did:key driver
          webvh.py          did:webvh driver (didwebvh-py)
          webvh_cache.py    fetch cache in Askar
    vc_data_model/v2_0/     models.py, validation.py, verification.py (7.1)
    vc_data_model/v1_1/     validation.py (4, 5)
    vc_data_model/versions.py   chooses v1.1 or v2.0 rules per document
    vc_data_integrity/v1_0/ models.py, algorithms.py (4.2-4.6)
    vc_bitstring_status_list/v1_0/  models.py, purposes.py (2.1), algorithms.py (3.1-3.4)
    vc_recognized_entities/v1_0/    models.py, algorithms.py (4.1-4.4)
    vc_render_method/v1_0/  models.py, algorithms.py (3.1-3.2)
    vc_barcodes/v1_0/       models.py, algorithms.py (3.1-3.2),
                            ecdsa_xi_2023.py (3.2.3)
    vc_jose_cose/cli.py     command line for the W3C test suite
    vc_jose_cose/v1_0/      jose.py, sd_jwt.py, cose.py (3, 5.1-5.3),
                            envelope.py (3.1.2, 3.2.2, 3.3.2),
                            key_discovery.py (4), keys.py (4.2),
                            validation.py (5.4), media_types.py (6.1)
    vc_di_eddsa/v1_0/       algorithms.py (3.1)
      cryptosuites/         eddsa_rdfc_2022.py (3.2), eddsa_jcs_2022.py (3.3),
                            ed25519_signature_2020.py (Appendix A)
    vc_di_ecdsa/v1_0/       algorithms.py (3.1), selective_disclosure.py (3.4)
      cryptosuites/         ecdsa_rdfc_2019.py (3.2), ecdsa_jcs_2019.py (3.3),
                            ecdsa_sd_2023.py (3.5-3.6)
    vc_di_bbs/v1_0/         algorithms.py (3.1)
      cryptosuites/         bbs_2023.py (3.2-3.3)
    vc_di_quantum_resistant/v1_0/   algorithms.py (3.1-3.2),
                            selective_disclosure.py (3.7)
      cryptosuites/         mldsa44/65/87 _rdfc_2024.py, _jcs_2024.py (3.3)
    vc_forgery_defense/v1_0/        models.py, algorithms.py (5.1-5.3)
    vcalm/v1_0/             routes.py, http.py (2.4), instances.py (2.3)
      auth/                 oauth2.py (2.4)
      services/             issuer.py (3.2), verifier.py (3.3),
                            holder.py (3.5), workflow.py (3.6),
                            status.py (appendix E)
      workflows/            exchanges.py, config.py, templates.py,
                            encryption.py (3.6), callbacks.py (3.6.8),
                            interactions.py (3.7),
                            presentation_request.py (3.4)
  tests/                    plugin-level tests
docker/                     Dockerfile and default ACA-Py config
controllers/                standalone apps that talk to the agent over HTTP
  did-resolver/             resolver page (its own pyproject, tests, Dockerfile)
```

Unit tests for a module go in a `tests/` folder next to it.

### Versions

Each specification has its own version directories, for example
`specs/did_resolution/v1_0/`. A new version of a specification goes in a
new directory next to the old one, so both can run side by side. The
version also appears in the endpoint path, as in `/1.0/identifiers/{did}`.

The package itself has a semantic version, which follows the ACA-Py
release it supports.

The plugin does not use ACA-Py's `definition.py` versioning. That is
meant for DIDComm protocol versions, and these endpoints are not DIDComm
protocols.

### Cryptosuites

Each cryptosuite specification is its own package under `specs/`, with its
own version directories, for example `specs/vc_di_eddsa/v1_0/`. Each
version has a `cryptosuites/` folder with one module per cryptosuite
(`cryptosuites/eddsa_rdfc_2022.py`, `cryptosuites/eddsa_jcs_2022.py`) and an
`algorithms.py` with what its cryptosuites share.

`vc_data_integrity` holds the cryptosuite interface (section 3,
Cryptographic Suites) and a registry keyed by cryptosuite name. Each
cryptosuite package registers its cryptosuites there when the package is
imported. A specification that defines a cryptosuite of its own will do the
same; for example, `vc_barcodes` for `ecdsa-xi-2023` (not implemented yet).

Cryptosuite packages: `vc_di_eddsa`, `vc_di_ecdsa`, `vc_di_bbs` and
`vc_di_quantum_resistant`. Each cryptosuite module sets `CRYPTOSUITE` to
the name it registers (`ed25519_signature_2020.py` sets `PROOF_TYPE`, as
that suite has no cryptosuite name). Algorithms a specification shares between its
cryptosuites go in `algorithms.py`, or in `selective_disclosure.py` for the
selective disclosure functions.

Registered cryptosuites (`tests/test_di_registry.py` checks this table
against the registry):

| Cryptosuite | Proof type | Specification | Module | Key types | Selective disclosure |
|---|---|---|---|---|---|
| `eddsa-rdfc-2022` | `DataIntegrityProof` | VC DI EdDSA 3.2 | `vc_di_eddsa/v1_0/cryptosuites/eddsa_rdfc_2022.py` | Ed25519 | no |
| `eddsa-jcs-2022` | `DataIntegrityProof` | VC DI EdDSA 3.3 | `vc_di_eddsa/v1_0/cryptosuites/eddsa_jcs_2022.py` | Ed25519 | no |
| `Ed25519Signature2020` | `Ed25519Signature2020` | VC DI EdDSA Appendix A | `vc_di_eddsa/v1_0/cryptosuites/ed25519_signature_2020.py` | Ed25519 | no |
| `ecdsa-rdfc-2019` | `DataIntegrityProof` | VC DI ECDSA 3.2 | `vc_di_ecdsa/v1_0/cryptosuites/ecdsa_rdfc_2019.py` | P-256, P-384 | no |
| `ecdsa-jcs-2019` | `DataIntegrityProof` | VC DI ECDSA 3.3 | `vc_di_ecdsa/v1_0/cryptosuites/ecdsa_jcs_2019.py` | P-256, P-384 | no |
| `ecdsa-sd-2023` | `DataIntegrityProof` | VC DI ECDSA 3.5-3.6 | `vc_di_ecdsa/v1_0/cryptosuites/ecdsa_sd_2023.py` | P-256 | yes |

`Ed25519Signature2020` (VC DI EdDSA, Appendix A) is the earlier suite whose
proofs have their own type and no `cryptosuite`. It is registered by that
proof type as well as by name, so an issuer instance can list it in
`cryptosuites` (the default `ed25519-2020` instance does). When issuing, the
`https://w3id.org/security/suites/ed25519-2020/v1` context is appended to a
document whose contexts do not define the proof type (VC Data Integrity
2.4.2 Context Injection). A verification method must be an
`Ed25519VerificationKey2020` with a `z6Mk...` (`0xed01`) key. A did:key
method can be expressed in that form or as `Multikey` (the did:key
`publicKeyFormat` option), and the did:key driver here always gives
`Multikey`, so a did:key `Multikey` method is accepted as its
`Ed25519VerificationKey2020` form.

`vc_di_quantum_resistant` has stubs for the ML-DSA cryptosuites only, one
module each: `mldsa44` (the First Public Working Draft), `mldsa65` (the
editor's draft only) and `mldsa87` (in the editor's draft's table inside an
HTML comment, so not defined yet). The SLH-DSA, FALCON and SQIsign
families are left out for now.

`bbs-2023` uses the selective disclosure functions that VC DI ECDSA
defines, in `vc_di_ecdsa/v1_0/selective_disclosure.py`.

### VC 1.1 credentials

The VCALM issuer and verifier also accept VC Data Model v1.1 credentials and
presentations: documents whose first `@context` is
`https://www.w3.org/2018/credentials/v1`. Every other document follows the
v2.0 rules, as before.

- **Checks.** The v1.1 MUSTs of sections 4 and 5: `@context`, `id`, `type`,
  `credentialSubject`, `issuer`, `issuanceDate` (required) and
  `expirationDate` as [XMLSCHEMA11-2] dateTimes (the timezone is optional,
  and read as UTC when absent), and `id` and `type` on `credentialStatus`,
  `credentialSchema` and `refreshService`. v1.1 does not require every term
  to be defined, so undefined terms are not refused, but a redefined
  protected term is. The RDF canonicalizing cryptosuites still refuse
  undefined terms when signing.
- **Validity.** `issuanceDate` to `expirationDate`, reported under those
  names in the verify results.
- **Issuing.** Proofs work as for v2.0. The `credentials/v1` context does not
  define `DataIntegrityProof`, so `https://w3id.org/security/data-integrity/v2`
  is appended unless the contexts already map it (VC Data Integrity 2.4.2).
  An instance that adds Bitstring Status List entries refuses v1.1
  credentials, because that status list extends VCDM 2.0.
- **Presentations.** Each presented credential is checked against its own
  version. A v1.1 credential needs its own proof: v1.1 has no self-asserted
  credential secured only by the presentation.
- **Not supported:** the JWT encoding (v1.1 6.3.1), StatusList2021, and
  v1.1 presentations made by the holder service.

### VC JOSE COSE

`vc_jose_cose` secures and verifies credentials and presentations with JOSE
(`vc+jwt`, `vp+jwt`), SD-JWT (`vc+sd-jwt`, `vp+sd-jwt`) and COSE_Sign1
(`vc+cose`, `vp+cose`). It has no admin routes yet; use it as a library or
from the command line.

- **Keys.** Verification methods of type `JsonWebKey` (4.2): ES256 (P-256),
  ES384 (P-384), ES512 (P-521) and EdDSA (Ed25519). `alg` must match the
  key. `kid` is the verification method id, and on verification may also be
  the JWK `kid` or the JWK thumbprint. A key whose id is a DID URL needs a
  `kid` (4.1.1). `iss`, when present, must match the issuer (4.1.2).
- **Checks.** `typ` and `cty` (COSE: 16 and 3), when present, must be the
  media types section 3 names. `alg: none` and `crit` are refused. The
  `vc` and `vp` claims are refused (3.1.3). Registered JWT claims (`iss`,
  `iat`, `exp` and the rest) are removed from the verified document, and
  are not enforced. The document must be a valid VCDM 2.0 credential or
  presentation.
- **Presentations.** Every credential must be an
  `EnvelopedVerifiableCredential` whose `id` is a `data:` URL of a secured
  credential (COSE: base64). Each is decoded and checked. Its signature is
  verified when its `kid` names a known key; otherwise a warning says the
  issuer key is not known.
- **SD-JWT.** Disclosure paths such as `credentialSubject.address.street`
  or `verifiableCredential[0]` (or JSON Pointers). `_sd_alg` is `sha-256`.
  `@context`, `type`, `credentialStatus`, `credentialSchema` and
  `relatedResource` are never made disclosable. Key Binding JWTs are not
  supported.

The command line follows the interface of the
[W3C test suite](https://github.com/w3c/vc-jose-cose-test-suite):

```sh
uv run python -m acapy_w3c.specs.vc_jose_cose.cli issue \
  --input credential.json --key vm.json --feature credential_sdjwt \
  --sd '["credentialSubject.address"]' --output out.json
uv run python -m acapy_w3c.specs.vc_jose_cose.cli verify \
  --input token.txt --key vm.json --feature credential_sdjwt --output out.json
```

`--feature` is `credential_` or `presentation_` followed by `jose`,
`sdjwt` or `cose`. The output is `{"result": "success" | "failure",
"data": ...}`: the token (COSE as base64) or the verified document.
`docker/vc-jose-cose.Dockerfile` builds an image that runs this command.

### VCALM endpoints

The VCALM services run on the public server, one path per instance
(VCALM 2.3 Instances):

| Service | Endpoints |
|---|---|
| Issuer (3.2) | `POST /issuers/{id}/credentials/issue`, `GET` and `DELETE /issuers/{id}/credentials/{credentialId}` |
| Verifier (3.3) | `POST /verifiers/{id}/credentials/verify`, `POST /verifiers/{id}/presentations/verify`, `POST /verifiers/{id}/challenges` |
| Holder (3.5) | `POST /holders/{id}/presentations`, `GET /holders/{id}/presentations`, `GET` and `DELETE /holders/{id}/presentations/{presentationId}`, `POST /holders/{id}/credentials/derive` (refused: no selective disclosure suite) |
| Workflow (3.6) | `POST /workflows`, `GET /workflows/{id}`, `POST /workflows/{id}/exchanges`, `GET` and `POST /workflows/{id}/exchanges/{exchangeId}`, `GET .../protocols`, `GET .../request`, `POST .../invite-request/response` |
| Coordinator (3.6.8, 3.7) | `POST /interactions` (makes an interaction URL for an exchange), `GET /interactions/{id}?iuv=1`, `POST /callbacks/{id}` |
| Status (appendix E) | `POST /statuses/{id}/status-lists`, `GET /statuses/{id}/status-lists/{listId}`, `POST /statuses/{id}/credentials/status` |

Instances come from the plugin configuration (`issuers`, `statuses`,
`holders`; see `common/config.py`). Each issuer and holder instance signs
with its own key, kept in Askar, as a `did:key` DID. Holder keys are
Ed25519. An issuer entry's `keyType` (`Ed25519`, `P-256` or `P-384`) sets
its key; without one, it is the first key type all its cryptosuites accept
(Ed25519 for EdDSA, P-256 for ECDSA).

The default issuer instances are `rdfc`, `jcs` and `multi` (EdDSA),
`ecdsa-rdfc-p256`, `ecdsa-rdfc-p384`, `ecdsa-jcs-p256`, `ecdsa-jcs-p384`,
`ecdsa-sd` (`ecdsa-sd-2023`, P-256) and `status`. An `ecdsa-sd-2023`
instance issues a base proof and takes the `mandatoryPointers` option;
other instances refuse it. Verifiers verify `ecdsa-sd-2023` derived proofs
and refuse base proofs.

Workflow steps support `createChallenge`, `verifiablePresentationRequest`
(DIDAuthentication and QueryByExample queries), `presentationSchema`,
`verifyPresentationResponseSchema`, `issueRequests` with JSONata credential
templates, `verifiablePresentation`, `redirectUrl`, `callback`, `nextStep`
and `stepTemplate` (JSONata). The step field `acceptedEncryption:
{"required": <boolean>}` is this plugin's own: VCALM defines no step field
for it. It makes the request carry a P-256 key of the exchange, and the
exchange decrypts the holder's JWE response. OID4VCI and OID4VP (`openId`)
are not supported and are refused.

Authorization (VCALM 2.4) is OAuth 2.0 with the client credentials grant:
`POST /oauth2/token`, with metadata at
`/.well-known/oauth-authorization-server`. With `oauth2.required` set,
endpoints a coordinator or administrator calls need a Bearer token whose
scope (`read:/path`, `write:/path`) allows the request. Endpoints anyone may
call stay open: taking part in an exchange, its protocols and request,
invite responses, interaction URLs, status list credentials and callbacks.
Without `oauth2.required` every endpoint is open, which suits a deployment
behind an authorizing proxy. ZCAPs are not supported.

### Dashboard

With `dashboard.port` set, a second server serves a dashboard for managing
the implementation as the W3C test suites see it. It shares the plugin's
profile and records. It serves:

- the VCALM API at short paths (`/credentials/issue`, `/credentials/verify`,
  `/credentials/status`, `/credentials/{id}`, `/presentations`,
  `/presentations/verify`, `/status-lists`, `/status-lists/{id}`,
  `/workflows/...`, `/interactions/...`, `/identifiers/{did}`), backed by
  the instances named in `dashboard.issuer`, `verifier`, `holder` and
  `status` (defaults: `status`, `default`, `default`, `default`);
- every instance at its own path, as on the public server, plus
  `/oauth2/token`;
- lists of workflows, exchanges, interaction URLs, credentials, status lists
  and the instances' DIDs;
- `GET /implementation`: the endpoints and, for the VC Data Model 2.0, Data
  Integrity EdDSA, Bitstring Status List and VCALM suites, the
  implementation entry and a `localConfig.cjs` to run the suite against
  this dashboard. The VC Data Model 2.0 suite sends no credentials with its
  requests, so its entry points at the public server instead;
- a page for browsers (`Accept: text/html`) at every path except interaction
  URLs, which keep their VCALM directions page.

URLs the dashboard hands out (workflows, exchanges, interaction URLs, status
lists) use its own base URL.

Access: taking part in an exchange, its request, interaction URLs, status
list credentials and DID resolution are open. For the rest, sign in with a
`did:key` (Ed25519), which gives `read`. To add `create` (issue, create
workflows, exchanges, interaction URLs, presentations and status lists) or
`manage` (update status, delete), ask for a challenge and paste the DID's
signature of it. Only scopes that `dashboard.grants` lists for the DID can
be added. An OAuth 2.0 Bearer token from `/oauth2/token` also works, as the
test suites send it: a `read:` scope gives read, a `write:` scope gives
create and manage.

| Setting | Environment variable | Description |
|---|---|---|
| `dashboard.port` | `ACAPY_W3C_DASHBOARD_PORT` | Port of the dashboard; unset, there is no dashboard |
| `dashboard.base_url` | `ACAPY_W3C_DASHBOARD_BASE_URL` | Public URL of the dashboard |
| `dashboard.title` | `ACAPY_W3C_DASHBOARD_TITLE` | Name shown on the page |
| `dashboard.tagline` | `ACAPY_W3C_DASHBOARD_TAGLINE` | Line under the name |
| `dashboard.grants` | `ACAPY_W3C_DASHBOARD_GRANTS` (JSON) | `{"did:key:...": ["create", "manage"]}` |
| `dashboard.tls_cert` | `ACAPY_W3C_DASHBOARD_TLS_CERT` | The dashboard's own PEM certificate chain; with `dashboard.tls_key`, it serves HTTPS whatever the public server does. Unset, the dashboard uses `tls_cert` and `tls_key` |
| `dashboard.tls_key` | `ACAPY_W3C_DASHBOARD_TLS_KEY` | PEM private key of `dashboard.tls_cert` |

To make a key and sign a challenge (the key file is readable by you only;
the key is never printed):

```sh
python -m acapy_w3c.dashboard.sign new KEYFILE   # prints the did:key
python -m acapy_w3c.dashboard.sign KEYFILE < challenge.txt   # prints the signature
```

### JSON-LD

JSON-LD processing uses [pyld](https://github.com/digitalbazaar/pyld),
which ACA-Py already depends on. JSON-LD is not a package under `specs/`,
because the plugin does not implement those specifications itself. What the
plugin adds is a document loader in `common/jsonld.py`. It serves known
contexts from local copies and does not fetch contexts over the network.

### Code conventions

- Functions, parameters and models use the spec's terms, in snake_case:
  `resolve`, `resolution_options`, `did_resolution_metadata`.
- Pydantic models use the spec's camelCase names as aliases, so the JSON
  matches the spec exactly.
- Each docstring gives the spec section number, title and link, for
  example:

  ```python
  async def resolve(did, resolution_options):
      """Resolve a DID to a DID document, with its metadata.

      Spec: 4.4 DID Resolution Algorithm
      https://www.w3.org/TR/did-resolution/#resolving-algorithm
      """
  ```

- Algorithm steps are comments in the spec's order, where the code does
  the step.
- Where code enforces a normative statement, the comment uses the
  statement's key from the
  [DID Resolution test suite](https://github.com/w3c/did-resolution-test-suite),
  for example `# 4.4 (1)`.

### Framework

- [aiohttp](https://docs.aiohttp.org/), the web framework ACA-Py runs on,
  for the public server.
- [pydantic](https://docs.pydantic.dev/) for the specifications' data
  models.

## Development

Uses [uv](https://docs.astral.sh/uv/).

```sh
uv sync --extra aca-py   # install with ACA-Py
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

### Docker

Build from the repo root:

```sh
docker build -f docker/Dockerfile -t acapy-w3c .
docker run --rm -p 3000:3000 -p 3001:3001 -p 8080:8080 acapy-w3c
```

`docker/vc-jose-cose.Dockerfile` builds the [VC JOSE COSE](#vc-jose-cose)
command line instead:

```sh
docker build -f docker/vc-jose-cose.Dockerfile -t acapy-w3c-jose-cose .
```

`docker/default.yml` is the ACA-Py config the image starts with. Its admin
API key and wallet key are placeholders; set your own for anything other
than local development.

## License

[Apache License 2.0](LICENSE)
