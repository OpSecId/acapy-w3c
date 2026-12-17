"""Plugin configuration.

Values come from the ``acapy_w3c`` section of ``--plugin-config`` (or
``--plugin-config-value acapy_w3c.<key>=<value>``), with environment
variables as a fallback:

- ``host`` or ``ACAPY_W3C_HOST``: interface the public server listens on.
  Default ``0.0.0.0``.
- ``port`` or ``ACAPY_W3C_PORT``: port the public server listens on.
  Default ``8080``.
- ``tls_cert`` or ``ACAPY_W3C_TLS_CERT``: path to a PEM certificate chain.
- ``tls_key`` or ``ACAPY_W3C_TLS_KEY``: path to the PEM private key of that
  certificate.
- ``cache_max_ttl`` or ``ACAPY_W3C_CACHE_MAX_TTL``: longest time, in seconds,
  a fetched file (such as a did:webvh log) stays cached. Default 3600.
- ``cache_negative_ttl`` or ``ACAPY_W3C_CACHE_NEGATIVE_TTL``: how long, in
  seconds, a failed fetch stays cached. Default 60.
- ``cache_max_entries`` or ``ACAPY_W3C_CACHE_MAX_ENTRIES``: most cached files
  kept. Default 1000.
- ``max_fetch_bytes`` or ``ACAPY_W3C_MAX_FETCH_BYTES``: largest file fetched.
  Default 5 MiB.
- ``allow_private_hosts`` or ``ACAPY_W3C_ALLOW_PRIVATE_HOSTS``: also fetch
  DID files from loopback, private and other non-public addresses (``true``
  or ``false``). Default false; for local testing only.
- ``ui_title`` or ``ACAPY_W3C_UI_TITLE``: name shown on the resolver page.
  Default ``DID Resolver``.
- ``ui_tagline`` or ``ACAPY_W3C_UI_TAGLINE``: line under the name.
- ``ui_accent`` or ``ACAPY_W3C_UI_ACCENT``: brand color of the resolver page,
  as ``#rrggbb``. Other values are ignored with a warning.
- ``base_url`` or ``ACAPY_W3C_BASE_URL``: the public URL of this server, for
  example ``https://vc.example``. URLs the services publish (status list
  credentials, exchanges, interaction URLs) start with it. Default
  ``http://localhost:<port>``.
- ``issuers``: VCALM issuer instances, a list of objects with ``id`` and
  ``cryptosuites`` (for example ``[{"id": "rdfc", "cryptosuites":
  ["eddsa-rdfc-2022"]}]``). Default: ``rdfc``, ``jcs`` and ``multi`` (both
  cryptosuites, two proofs per credential), ``ed25519-2020``
  (Ed25519Signature2020) and ``status`` (eddsa-rdfc-2022, with a revocation
  BitstringStatusListEntry). An instance with ``status:
  {"service": <status instance id>, "statusPurposes": [...]}`` adds one
  status entry per purpose; ``status.indexAllocator`` names the
  index-allocation context of those entries (VCALM E.1).
- ``statuses``: VCALM status instances, a list of objects with ``id`` and
  ``issuer`` (the issuer instance whose key signs the status list
  credentials). Default: ``default``, signed by ``status``.
- ``holders``: VCALM holder instances, a list of objects with ``id``.
  Default: ``default``.
- ``workflow_issuer``: the issuer instance that VCALM workflows issue
  credentials with. Default ``rdfc``.
- ``oauth2``: OAuth 2.0 for the VCALM endpoints: ``required`` (a Bearer
  token is needed on coordinator endpoints), ``clients`` (objects with
  ``client_id``, ``client_secret_sha256`` and ``scopes``) and
  ``token_lifetime`` in seconds. See ``specs/vcalm/v1_0/auth/oauth2.py``.

Dashboard (a second server, for managing a test suite implementation; see
``acapy_w3c/dashboard``):

- ``dashboard.port`` or ``ACAPY_W3C_DASHBOARD_PORT``: port of the dashboard
  server. Without it the dashboard does not run.
- ``dashboard.base_url`` or ``ACAPY_W3C_DASHBOARD_BASE_URL``: its public URL.
  Default ``http(s)://localhost:<dashboard port>``.
- ``dashboard.tls_cert`` / ``ACAPY_W3C_DASHBOARD_TLS_CERT`` and
  ``dashboard.tls_key`` / ``ACAPY_W3C_DASHBOARD_TLS_KEY``: the dashboard's
  own certificate and key (both or neither). Without them the dashboard uses
  ``tls_cert`` and ``tls_key``, so it serves HTTPS when the public server
  does. With them the dashboard can serve HTTPS while the public server
  serves plain HTTP.
- ``dashboard.title`` / ``ACAPY_W3C_DASHBOARD_TITLE`` and
  ``dashboard.tagline`` / ``ACAPY_W3C_DASHBOARD_TAGLINE``: page branding;
  ``ui_accent`` is shared with the resolver page.
- ``dashboard.grants`` or ``ACAPY_W3C_DASHBOARD_GRANTS`` (JSON): the
  permissions each ``did:key`` may add to its session, for example
  ``{"did:key:z6Mk...": ["create", "manage"]}``.
- ``dashboard.issuer``, ``verifier``, ``holder``, ``status``: the instances
  behind the dashboard's routes. Defaults ``status``, ``default``,
  ``default``, ``default``.

With both ``tls_cert`` and ``tls_key`` the server serves HTTPS. Without them
it serves plain HTTP, for use behind a proxy that terminates TLS: the DID
Resolution HTTPS binding requires TLS (DID Resolution 9.1).
"""

import json
import logging
import os
import re
from dataclasses import dataclass

from acapy_agent.config.base import BaseSettings

PLUGIN_CONFIG_KEY = "plugin_config"
PLUGIN_CONFIG_SECTION = "acapy_w3c"
HOST_ENV = "ACAPY_W3C_HOST"
PORT_ENV = "ACAPY_W3C_PORT"
TLS_CERT_ENV = "ACAPY_W3C_TLS_CERT"
TLS_KEY_ENV = "ACAPY_W3C_TLS_KEY"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8080
DEFAULT_CACHE_MAX_TTL = 3600
DEFAULT_CACHE_NEGATIVE_TTL = 60
DEFAULT_CACHE_MAX_ENTRIES = 1000
DEFAULT_MAX_FETCH_BYTES = 5 * 1024 * 1024
DEFAULT_UI_TITLE = "DID Resolver"
DEFAULT_UI_TAGLINE = "Resolve a DID and inspect the result"
ACCENT_PATTERN = re.compile(r"#[0-9a-fA-F]{6}")

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class Config:
    """Configuration of the public server shared by every spec."""

    host: str
    port: int
    tls_cert: str | None = None
    tls_key: str | None = None
    cache_max_ttl: int = DEFAULT_CACHE_MAX_TTL
    cache_negative_ttl: int = DEFAULT_CACHE_NEGATIVE_TTL
    cache_max_entries: int = DEFAULT_CACHE_MAX_ENTRIES
    max_fetch_bytes: int = DEFAULT_MAX_FETCH_BYTES
    allow_private_hosts: bool = False
    ui_title: str = DEFAULT_UI_TITLE
    ui_tagline: str = DEFAULT_UI_TAGLINE
    ui_accent: str | None = None
    base_url: str | None = None
    issuers: tuple = ()
    statuses: tuple = ()
    holders: tuple = ()
    workflow_issuer: str = "rdfc"
    oauth2: dict | None = None
    dashboard: dict | None = None
    # Set on the dashboard's copy of the configuration: the public server's
    # own URL (public_url is then the dashboard's URL)
    plugin_url: str | None = None

    @property
    def public_url(self) -> str:
        """The public base URL, without a trailing slash."""
        if self.base_url:
            return str(self.base_url).rstrip("/")
        scheme = "https" if self.tls else "http"
        return f"{scheme}://localhost:{self.port}"

    @property
    def server_url(self) -> str:
        """The public server's URL (also from the dashboard's configuration)."""
        return self.plugin_url or self.public_url

    @property
    def dashboard_url(self) -> str | None:
        """The dashboard's public URL, without a trailing slash; None if off."""
        dashboard = self.dashboard or {}
        if not dashboard.get("port"):
            return None
        if dashboard.get("base_url"):
            return str(dashboard["base_url"]).rstrip("/")
        scheme = "https" if all(self.dashboard_tls) else "http"
        return f"{scheme}://localhost:{dashboard['port']}"

    @property
    def dashboard_tls(self) -> tuple[str | None, str | None]:
        """The dashboard's certificate and key: its own, else the server's."""
        dashboard = self.dashboard or {}
        if dashboard.get("tls_cert"):
            return dashboard["tls_cert"], dashboard["tls_key"]
        return self.tls_cert, self.tls_key

    @property
    def tls(self) -> bool:
        """Whether the server serves HTTPS."""
        return bool(self.tls_cert and self.tls_key)

    @classmethod
    def from_settings(cls, settings: BaseSettings) -> "Config":
        """Read the configuration from ACA-Py settings and the environment."""
        section = (settings.get(PLUGIN_CONFIG_KEY) or {}).get(PLUGIN_CONFIG_SECTION) or {}

        def value(key: str, env: str, default=None):
            found = section.get(key)
            return found if found is not None else os.getenv(env, default)

        tls_cert = value("tls_cert", TLS_CERT_ENV)
        tls_key = value("tls_key", TLS_KEY_ENV)
        if bool(tls_cert) != bool(tls_key):
            raise ValueError(
                f"{PLUGIN_CONFIG_SECTION}: set both tls_cert and tls_key, or neither"
            )
        return cls(
            host=str(value("host", HOST_ENV, DEFAULT_HOST)),
            port=int(value("port", PORT_ENV, DEFAULT_PORT)),
            tls_cert=tls_cert or None,
            tls_key=tls_key or None,
            cache_max_ttl=int(
                value("cache_max_ttl", "ACAPY_W3C_CACHE_MAX_TTL", DEFAULT_CACHE_MAX_TTL)
            ),
            cache_negative_ttl=int(
                value(
                    "cache_negative_ttl",
                    "ACAPY_W3C_CACHE_NEGATIVE_TTL",
                    DEFAULT_CACHE_NEGATIVE_TTL,
                )
            ),
            cache_max_entries=int(
                value(
                    "cache_max_entries",
                    "ACAPY_W3C_CACHE_MAX_ENTRIES",
                    DEFAULT_CACHE_MAX_ENTRIES,
                )
            ),
            max_fetch_bytes=int(
                value(
                    "max_fetch_bytes",
                    "ACAPY_W3C_MAX_FETCH_BYTES",
                    DEFAULT_MAX_FETCH_BYTES,
                )
            ),
            allow_private_hosts=flag(
                value("allow_private_hosts", "ACAPY_W3C_ALLOW_PRIVATE_HOSTS", False)
            ),
            ui_title=str(value("ui_title", "ACAPY_W3C_UI_TITLE", DEFAULT_UI_TITLE)),
            ui_tagline=str(
                value("ui_tagline", "ACAPY_W3C_UI_TAGLINE", DEFAULT_UI_TAGLINE)
            ),
            ui_accent=accent(value("ui_accent", "ACAPY_W3C_UI_ACCENT")),
            base_url=(value("base_url", "ACAPY_W3C_BASE_URL") or None),
            issuers=tuple(section.get("issuers") or ()),
            statuses=tuple(section.get("statuses") or ()),
            holders=tuple(section.get("holders") or ()),
            workflow_issuer=str(section.get("workflow_issuer") or "rdfc"),
            oauth2=section.get("oauth2") or None,
            dashboard=dashboard_settings(section.get("dashboard") or {}),
        )


DASHBOARD_ENV = {
    "port": "ACAPY_W3C_DASHBOARD_PORT",
    "base_url": "ACAPY_W3C_DASHBOARD_BASE_URL",
    "title": "ACAPY_W3C_DASHBOARD_TITLE",
    "tagline": "ACAPY_W3C_DASHBOARD_TAGLINE",
    "grants": "ACAPY_W3C_DASHBOARD_GRANTS",
    "tls_cert": "ACAPY_W3C_DASHBOARD_TLS_CERT",
    "tls_key": "ACAPY_W3C_DASHBOARD_TLS_KEY",
}


def dashboard_settings(section: dict) -> dict | None:
    """The dashboard settings: the plugin section, then the environment."""
    settings = dict(section)
    for key, env in DASHBOARD_ENV.items():
        if settings.get(key) is None and os.getenv(env):
            settings[key] = os.getenv(env)
    if isinstance(settings.get("grants"), str):
        settings["grants"] = json.loads(settings["grants"])
    if settings.get("port") is not None:
        settings["port"] = int(settings["port"])
    if bool(settings.get("tls_cert")) != bool(settings.get("tls_key")):
        raise ValueError(
            f"{PLUGIN_CONFIG_SECTION}.dashboard: set both tls_cert and tls_key, "
            "or neither"
        )
    return settings or None


def flag(value) -> bool:
    """A boolean setting: true for True or "true", "1", "yes" (any case)."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes")


def accent(color) -> str | None:
    """The color if it is ``#rrggbb``; otherwise None, with a warning."""
    if not color:
        return None
    if ACCENT_PATTERN.fullmatch(str(color)):
        return str(color).lower()
    LOGGER.warning(
        "%s: ui_accent %r is not a #rrggbb color; using the default",
        PLUGIN_CONFIG_SECTION,
        color,
    )
    return None
