# acapy-w3c

An [ACA-Py](https://github.com/openwallet-foundation/acapy) plugin that
implements W3C specifications. The first one is
[DID Resolution](https://www.w3.org/TR/did-resolution/).

> **Status:** scaffold only. The package layout, configuration names and
> stubs are in place; no endpoint is implemented yet.

## Description

The plugin implements W3C specifications directly from their text. It does
not wrap ACA-Py's own implementations. For example, DID Resolution has its
own resolution algorithm and DID method drivers, and it does not use ACA-Py's
`DIDResolver`. ACA-Py's resolver keeps working as before.

The W3C endpoints run on a public HTTP server on their own port. This is
separate from the ACA-Py admin API, so clients do not need the admin API key.

### Specifications

| Specification | Version | Package | Endpoint |
|---|---|---|---|
| [DID Resolution](https://www.w3.org/TR/did-resolution/) | v1.0 (CRD 2026-11-30) | `acapy_w3c.specs.did_resolution` | `GET /1.0/identifiers/{did}` |

Supported DID methods for DID Resolution:

| Method | Spec |
|---|---|
| `did:key` | [did:key method](https://w3c-ccg.github.io/did-key-spec/) |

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
| `port` | `ACAPY_W3C_PORT` | Port the public server listens on |

```yaml
# --plugin-config plugin-config.yml
acapy_w3c:
  host: 0.0.0.0
  port: 8080
```

All specifications share one server and one configuration section.

## Design

### Layout

```
acapy_w3c/
  __init__.py               setup(): sets up every spec
  common/                   code shared by every spec
    config.py               acapy_w3c settings and ACAPY_W3C_* variables
    server.py               public aiohttp server
  specs/
    did_resolution/
      __init__.py           setup(): sets up the current version
      v1_0/
        __init__.py         setup() for v1.0
        routes.py           9.1 HTTP(S) Binding
        resolve.py          4. DID Resolution, 4.4 DID Resolution Algorithm
        models.py           4.1-4.3, 7, 8: pydantic models
        methods/
          key.py            did:key driver
tests/                      unit tests sit next to the code they test
docker/                     Dockerfile and default ACA-Py config
```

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

`docker/default.yml` is the ACA-Py config the image starts with. Its admin
API key and wallet key are placeholders; set your own for anything other
than local development.

## License

[Apache License 2.0](LICENSE)
