# DID resolver

A DID resolver page for a w3c-vc-implementation agent. It is an ACA-Py controller: a
separate app that talks to the agent over HTTP and imports nothing from the
plugin.

The page resolves a DID and shows the DID resolution result, the DID
document and their metadata. It calls `GET /1.0/identifiers/{did}` on its
own origin; the app forwards that call to the agent's DID Resolution HTTP(S)
binding (DID Resolution 9.1) and returns the agent's status, `Content-Type`
and body unchanged. The DID, query and `Accept` header reach the agent as
the client sent them.

`GET /{did}` with an `Accept` header that ranks `application/did-resolution`
first is a shortcut for `GET /1.0/identifiers/{did}`. Any other `Accept`
gets a 404.

## Settings

Environment variables:

| Variable | Meaning | Default |
|---|---|---|
| `AGENT_VCALM_URL` | Base URL of the agent's public server (its `vcalm.port`), for example `http://localhost:8080` | required |
| `HOST`, `PORT` | Where the app listens | `0.0.0.0`, `8000` |
| `RESOLVER_TITLE` | Name shown on the page and in the tab | `DID Resolver` |
| `RESOLVER_TAGLINE` | Line under the name | `Resolve a DID and inspect the result` |
| `RESOLVER_ACCENT` | Brand color, `#rrggbb`; anything else is ignored | the page's blue |

## Run

```sh
uv sync
AGENT_VCALM_URL=http://localhost:8080 uv run did-resolver
```

With Docker, from this folder:

```sh
docker build -t did-resolver .
docker run --rm -p 8000:8000 -e AGENT_VCALM_URL=http://host.docker.internal:8080 did-resolver
```

## Test

```sh
uv run ruff check . && uv run ruff format --check .
uv run pytest
```

The tests run the app against a stand-in agent; they need no ACA-Py.
