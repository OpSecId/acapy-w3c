"""Plugin configuration.

Values come from the ``w3c-vc-implementation`` section of
``--plugin-config`` (or ``--plugin-config-value
w3c-vc-implementation.<key>=<value>``), with environment variables as a
fallback.

The public server's settings are in its ``vcalm`` block
(``w3c-vc-implementation.vcalm.<key>``). The server serves the VCALM
endpoints and DID resolution.

- ``vcalm.host`` or ``ACAPY_W3C_VCALM_HOST``: interface the public server
  listens on. Default ``0.0.0.0``.
- ``vcalm.port`` or ``ACAPY_W3C_VCALM_PORT``: port the public server listens
  on. Default ``8080``.
- ``vcalm.tls_cert`` or ``ACAPY_W3C_VCALM_TLS_CERT``: path to a PEM
  certificate chain.
- ``vcalm.tls_key`` or ``ACAPY_W3C_VCALM_TLS_KEY``: path to the PEM private
  key of that certificate.
- ``vcalm.public_url`` or ``ACAPY_W3C_VCALM_PUBLIC_URL``: the public URL of this
  server, for example ``https://vc.example``. URLs the services publish
  (status list credentials, workflows, exchanges) start with it. Default
  ``http://localhost:<port>``.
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
- ``zcap``: authorization capabilities for the VCALM endpoints:
  ``controller`` (the DID that controls each instance's root capability,
  unless the instance names its own ``controller``) and ``required`` (a
  capability invocation or an OAuth 2.0 token is needed on coordinator
  endpoints). An issuer, status or holder instance may name a
  ``controller``. See ``specs/vcalm/v1_0/auth/zcap.py``.

The user interfaces are ACA-Py controllers outside the plugin
(``controllers/did-resolver`` and ``controllers/admin-console``), with their
own settings.

With both ``vcalm.tls_cert`` and ``vcalm.tls_key`` the server serves HTTPS. Without them
it serves plain HTTP, for use behind a proxy that terminates TLS: the DID
Resolution HTTPS binding requires TLS (DID Resolution 9.1).
"""

import os
from dataclasses import dataclass

from acapy_agent.config.base import BaseSettings

PLUGIN_CONFIG_KEY = "plugin_config"
PLUGIN_CONFIG_SECTION = "w3c-vc-implementation"
VCALM_SECTION = "vcalm"
HOST_ENV = "ACAPY_W3C_VCALM_HOST"
PORT_ENV = "ACAPY_W3C_VCALM_PORT"
TLS_CERT_ENV = "ACAPY_W3C_VCALM_TLS_CERT"
TLS_KEY_ENV = "ACAPY_W3C_VCALM_TLS_KEY"
PUBLIC_URL_ENV = "ACAPY_W3C_VCALM_PUBLIC_URL"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8080
DEFAULT_CACHE_MAX_TTL = 3600
DEFAULT_CACHE_NEGATIVE_TTL = 60
DEFAULT_CACHE_MAX_ENTRIES = 1000
DEFAULT_MAX_FETCH_BYTES = 5 * 1024 * 1024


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
    # The public URL, without a trailing slash. Default
    # http(s)://localhost:<port>
    public_url: str | None = None
    issuers: tuple = ()
    statuses: tuple = ()
    holders: tuple = ()
    workflow_issuer: str = "rdfc"
    oauth2: dict | None = None
    zcap: dict | None = None

    def __post_init__(self):
        """Fill in the default public URL, and drop a trailing slash."""
        if self.public_url:
            url = str(self.public_url).rstrip("/")
        else:
            scheme = "https" if self.tls else "http"
            url = f"{scheme}://localhost:{self.port}"
        object.__setattr__(self, "public_url", url)

    @property
    def tls(self) -> bool:
        """Whether the server serves HTTPS."""
        return bool(self.tls_cert and self.tls_key)

    @classmethod
    def from_settings(cls, settings: BaseSettings) -> "Config":
        """Read the configuration from ACA-Py settings and the environment."""
        section = (settings.get(PLUGIN_CONFIG_KEY) or {}).get(PLUGIN_CONFIG_SECTION) or {}
        server = section.get(VCALM_SECTION) or {}

        def value(key: str, env: str, default=None, source=section):
            found = source.get(key)
            return found if found is not None else os.getenv(env, default)

        def server_value(key: str, env: str, default=None):
            return value(key, env, default, server)

        tls_cert = server_value("tls_cert", TLS_CERT_ENV)
        tls_key = server_value("tls_key", TLS_KEY_ENV)
        if bool(tls_cert) != bool(tls_key):
            raise ValueError(
                f"{PLUGIN_CONFIG_SECTION}.{VCALM_SECTION}: set both tls_cert and "
                "tls_key, or neither"
            )
        return cls(
            host=str(server_value("host", HOST_ENV, DEFAULT_HOST)),
            port=int(server_value("port", PORT_ENV, DEFAULT_PORT)),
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
            public_url=(server_value("public_url", PUBLIC_URL_ENV) or None),
            issuers=tuple(section.get("issuers") or ()),
            statuses=tuple(section.get("statuses") or ()),
            holders=tuple(section.get("holders") or ()),
            workflow_issuer=str(section.get("workflow_issuer") or "rdfc"),
            oauth2=section.get("oauth2") or None,
            zcap=section.get("zcap") or None,
        )


def flag(value) -> bool:
    """A boolean setting: true for True or "true", "1", "yes" (any case)."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes")
