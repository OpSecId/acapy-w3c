"""Plugin configuration.

Values come from the ``acapy_w3c`` section of ``--plugin-config`` (or
``--plugin-config-value acapy_w3c.<key>=<value>``), with environment
variables as a fallback:

- ``host`` or ``ACAPY_W3C_HOST``: interface the public server listens on.
- ``port`` or ``ACAPY_W3C_PORT``: port the public server listens on.
"""

from dataclasses import dataclass

from acapy_agent.config.base import BaseSettings

PLUGIN_CONFIG_SECTION = "acapy_w3c"
HOST_ENV = "ACAPY_W3C_HOST"
PORT_ENV = "ACAPY_W3C_PORT"


@dataclass(frozen=True)
class Config:
    """Configuration of the public server shared by every spec."""

    host: str
    port: int

    @classmethod
    def from_settings(cls, settings: BaseSettings) -> "Config":
        """Read the configuration from ACA-Py settings and the environment."""
        raise NotImplementedError
