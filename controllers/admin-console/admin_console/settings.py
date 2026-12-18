"""The console's settings, read from environment variables.

The agent:

- ``AGENT_VCALM_URL``: base URL of the agent's public server (its
  ``vcalm.port``), as the console reaches it. Required.
- ``AGENT_VCALM_PUBLIC_URL``: the same server's URL as the agent writes it into
  records (its ``vcalm.public_url``), when it differs from ``AGENT_VCALM_URL``, for
  example behind a reverse proxy. Default ``AGENT_VCALM_URL``.
- ``AGENT_ADMIN_URL``: base URL of the agent's ACA-Py admin API. Required.
- ``AGENT_ADMIN_API_KEY``: the admin API key, if the agent has one.
- ``AGENT_TENANT_TOKEN``: with multitenancy, a tenant's token; the console
  then indexes that tenant's wallet. Or ``AGENT_WALLET_ID`` and
  ``AGENT_WALLET_KEY``, to ask the admin API for the token.
- ``AGENT_CLIENT_ID`` and ``AGENT_CLIENT_SECRET``: an OAuth 2.0 client of
  the plugin's token endpoint, for the VCALM API. Without them the console
  sends no token.
- ``ROOT_CONTROLLER_SEED``: 32 characters, the Ed25519 seed of the console's
  root controller (as ACA-Py's ``--seed``). Its did:key goes in the agent's
  ``zcap.controller``; the console then signs its VCALM calls with it,
  invoking each instance's root capability, instead of sending a token.

The console:

- ``CONSOLE_PUBLIC_URL``: the console's public URL, used in interaction URLs and
  callback URLs. Default ``http://localhost:<PORT>``.
- ``HOST`` and ``PORT``: where it listens. Defaults ``0.0.0.0`` and ``8000``.
- ``CONSOLE_TITLE``, ``CONSOLE_TAGLINE``: name and line shown on the page.
- ``CONSOLE_ACCENT``: brand color as ``#rrggbb``; anything else is ignored.
- ``CONSOLE_GRANTS``: JSON object from a did:key to the scopes it may add
  to its session, ``create`` and ``manage``.
- ``CONSOLE_ISSUER``, ``CONSOLE_VERIFIER``, ``CONSOLE_HOLDER``,
  ``CONSOLE_STATUS``: the agent's instances the page works with. Defaults
  ``status``, ``default``, ``default``, ``default``.
- ``CONSOLE_IMPLEMENTATION``: the implementation's name in test-suite
  configurations. Default ``CONSOLE_TITLE`` when that is set, else
  ``w3c-vc-implementation``.
- ``CONSOLE_DB``: path of the SQLite file. Default ``admin-console.db``.
- ``CONSOLE_SYNC_SECONDS``: seconds between index syncs. Default ``60``.
"""

import json
import logging
import os
import re
from dataclasses import dataclass, field

LOGGER = logging.getLogger(__name__)

DEFAULT_TITLE = "VCALM Admin Console"
DEFAULT_TAGLINE = "Coordinate a VCALM implementation"
ACCENT = re.compile(r"#[0-9a-fA-F]{6}")
GRANTABLE = ("create", "manage")


@dataclass(frozen=True)
class Settings:
    """The console's settings."""

    agent_url: str
    agent_admin_url: str
    agent_public_url: str = ""
    admin_api_key: str | None = None
    tenant_token: str | None = None
    wallet_id: str | None = None
    wallet_key: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    root_seed: str | None = field(default=None, repr=False)
    base_url: str = ""
    host: str = "0.0.0.0"
    port: int = 8000
    title: str = DEFAULT_TITLE
    tagline: str = DEFAULT_TAGLINE
    accent: str | None = None
    grants: dict = field(default_factory=dict)
    issuer: str = "status"
    verifier: str = "default"
    holder: str = "default"
    status: str = "default"
    implementation: str = "w3c-vc-implementation"
    db_path: str = "admin-console.db"
    sync_seconds: float = 60.0

    def __post_init__(self):
        """Fill the URL defaults."""
        if not self.agent_public_url:
            object.__setattr__(self, "agent_public_url", self.agent_url)
        if not self.base_url:
            object.__setattr__(self, "base_url", f"http://localhost:{self.port}")

    @classmethod
    def from_env(cls, env=os.environ) -> "Settings":
        """Read the settings from environment variables."""

        def url(name: str, required: bool = False) -> str:
            value = env.get(name, "").rstrip("/")
            if required and not value:
                raise ValueError(f"{name} is not set")
            return value

        port = int(env.get("PORT", "8000"))
        if env.get("AGENT_WALLET_ID") and not env.get("AGENT_WALLET_KEY"):
            raise ValueError("AGENT_WALLET_ID is set without AGENT_WALLET_KEY")
        if bool(env.get("AGENT_CLIENT_ID")) != bool(env.get("AGENT_CLIENT_SECRET")):
            raise ValueError(
                "set both AGENT_CLIENT_ID and AGENT_CLIENT_SECRET, or neither"
            )
        root_seed = env.get("ROOT_CONTROLLER_SEED") or None
        if root_seed is not None and len(root_seed.encode()) != 32:
            raise ValueError("ROOT_CONTROLLER_SEED must be 32 characters")
        return cls(
            agent_url=url("AGENT_VCALM_URL", required=True),
            agent_admin_url=url("AGENT_ADMIN_URL", required=True),
            agent_public_url=url("AGENT_VCALM_PUBLIC_URL"),
            admin_api_key=env.get("AGENT_ADMIN_API_KEY") or None,
            tenant_token=env.get("AGENT_TENANT_TOKEN") or None,
            wallet_id=env.get("AGENT_WALLET_ID") or None,
            wallet_key=env.get("AGENT_WALLET_KEY") or None,
            client_id=env.get("AGENT_CLIENT_ID") or None,
            client_secret=env.get("AGENT_CLIENT_SECRET") or None,
            root_seed=root_seed,
            base_url=url("CONSOLE_PUBLIC_URL") or f"http://localhost:{port}",
            host=env.get("HOST", "0.0.0.0"),
            port=port,
            title=env.get("CONSOLE_TITLE", DEFAULT_TITLE),
            tagline=env.get("CONSOLE_TAGLINE", DEFAULT_TAGLINE),
            accent=accent(env.get("CONSOLE_ACCENT")),
            grants=grants(env.get("CONSOLE_GRANTS")),
            issuer=env.get("CONSOLE_ISSUER") or "status",
            verifier=env.get("CONSOLE_VERIFIER") or "default",
            holder=env.get("CONSOLE_HOLDER") or "default",
            status=env.get("CONSOLE_STATUS") or "default",
            implementation=env.get("CONSOLE_IMPLEMENTATION")
            or env.get("CONSOLE_TITLE")
            or "w3c-vc-implementation",
            db_path=env.get("CONSOLE_DB") or "admin-console.db",
            sync_seconds=float(env.get("CONSOLE_SYNC_SECONDS", "60")),
        )


def accent(value: str | None) -> str | None:
    """A #rrggbb color in lower case, or None (logged) for anything else."""
    if not value:
        return None
    if not ACCENT.fullmatch(value):
        LOGGER.warning(
            "CONSOLE_ACCENT %r is not a #rrggbb color; using the default", value
        )
        return None
    return value.lower()


def grants(value: str | None) -> dict:
    """CONSOLE_GRANTS as {did: [scope, ...]}, keeping only grantable scopes."""
    if not value:
        return {}
    parsed = json.loads(value)
    if not isinstance(parsed, dict):
        raise ValueError("CONSOLE_GRANTS is not a JSON object")
    return {
        str(did): [scope for scope in scopes if scope in GRANTABLE]
        for did, scopes in parsed.items()
        if isinstance(scopes, list)
    }
