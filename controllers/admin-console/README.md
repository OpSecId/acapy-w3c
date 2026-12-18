# Admin console

An admin console for a [w3c-vc-implementation](../../README.md) agent. It is an ACA-Py
controller, not a plugin: a separate app that talks to the agent over HTTP.

The console is a [VCALM](https://www.w3.org/TR/vcalm/) coordinator. It serves:

- the console page, behind did:key sign-in;
- interaction URLs (`/interactions/{id}?iuv=1`, VCALM 3.7) and callback URLs
  (`/callbacks/{id}`, VCALM 3.6.8);
- the W3C test suites' configuration for the agent (the Implementation tab).

Test suites, holder wallets and verifiers call the agent's public server
directly. The console calls the agent's VCALM API as its root controller
(see [Root controller](#root-controller)) or with its own OAuth 2.0 token,
and keeps an index of the agent's records in a SQLite file, read from
the agent's admin list endpoints (`/w3c/vcalm/*`).

## Settings

| Variable | Meaning | Default |
|---|---|---|
| `AGENT_VCALM_URL` | The agent's public server (its `vcalm.port`), as the console reaches it | required |
| `AGENT_VCALM_PUBLIC_URL` | The same server's URL as the agent writes it into records (its `vcalm.public_url`) | `AGENT_VCALM_URL` |
| `AGENT_ADMIN_URL` | The agent's ACA-Py admin API | required |
| `AGENT_ADMIN_API_KEY` | The admin API key, if the agent has one | none |
| `AGENT_TENANT_TOKEN` | With multitenancy, a tenant's token: the console indexes that tenant's wallet | none |
| `AGENT_WALLET_ID`, `AGENT_WALLET_KEY` | With multitenancy, a tenant wallet to ask a token for | none |
| `AGENT_CLIENT_ID`, `AGENT_CLIENT_SECRET` | An OAuth 2.0 client of the plugin's token endpoint | none (no token sent) |
| `ROOT_CONTROLLER_SEED` | 32 characters, the Ed25519 seed of the console's root controller; the console then signs its VCALM calls instead of sending a token | none |
| `CONSOLE_PUBLIC_URL` | The console's public URL, used in interaction URLs | `http://localhost:<PORT>` |
| `HOST`, `PORT` | Where the console listens | `0.0.0.0`, `8000` |
| `CONSOLE_TITLE`, `CONSOLE_TAGLINE` | Name and line shown on the page | `VCALM Admin Console`, `Coordinate a VCALM implementation` |
| `CONSOLE_ACCENT` | Brand color, `#rrggbb` | the page's blue |
| `CONSOLE_GRANTS` | JSON object from a did:key to the scopes it may add, `create` and `manage` | `{}` |
| `CONSOLE_ISSUER`, `CONSOLE_VERIFIER`, `CONSOLE_HOLDER`, `CONSOLE_STATUS` | The agent's instances the page works with | `status`, `default`, `default`, `default` |
| `CONSOLE_IMPLEMENTATION` | The implementation's name in test-suite configurations | `CONSOLE_TITLE` if set, else `w3c-vc-implementation` |
| `CONSOLE_DB` | The SQLite file | `admin-console.db` |
| `CONSOLE_SYNC_SECONDS` | Seconds between index syncs; `0` turns the sync off | `60` |

## Root controller

With `ROOT_CONTROLLER_SEED` set, the console signs each call to an agent
instance with the seed's key, invoking the instance's root capability
(`urn:zcap:root:<instance URL>`), as the W3C test suites' ezcap client
signs. The seed's 32 characters are the key's bytes, as with ACA-Py's
`--seed`; generate it, for example with `openssl rand -hex 16`, and keep it
secret. The console logs its did:key at startup and shows it on the
Implementation tab. Set that DID as the agent's `zcap.controller`:

```yaml
w3c-vc-implementation:
  zcap:
    required: true
    controller: did:key:z6Mk...
```

The agent's `vcalm.public_url` must match `AGENT_VCALM_PUBLIC_URL`: the
signature names its host, and the root capability its URL.

## Sign-in

Without a session the page is a public view of the implementation:
`GET /implementation` gives its endpoints, issuer and status DIDs, root
controller and test-suite configurations, without the OAuth 2.0 client or
the VCALM suite's interaction URL. Records (workflows, interactions,
credentials, status lists, identifiers) need a session.

Signing in with a did:key gives read access. To add `create` or `manage`,
ask for a challenge on the page, sign it with the DID's key and paste the
signature. `CONSOLE_GRANTS` must grant the DID those scopes. To make a key
and sign:

```sh
uv run python -m admin_console.sign new KEYFILE   # prints the DID
uv run python -m admin_console.sign KEYFILE        # paste the challenge, Ctrl-D
```

## Run

```sh
uv sync
AGENT_VCALM_URL=http://localhost:8080 AGENT_ADMIN_URL=http://localhost:8031 \
  AGENT_ADMIN_API_KEY=... uv run admin-console
```

With Docker:

```sh
docker build -t admin-console .
docker run -p 8000:8000 -e AGENT_VCALM_URL=http://agent:8080 \
  -e AGENT_ADMIN_URL=http://agent:8031 -e CONSOLE_DB=/data/console.db \
  -v console-data:/data admin-console
```

## Test

```sh
uv run pytest
uv run ruff check . && uv run ruff format --check .
```
