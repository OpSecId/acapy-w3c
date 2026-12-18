"""Public HTTP server shared by every spec.

The W3C endpoints run on their own aiohttp server, separate from the ACA-Py
admin API, so clients do not need the admin API key. The server starts on the
ACA-Py startup event and stops on the shutdown event. Each spec version adds
its routes to the shared app with ``public_app(context)`` during setup, before
the server starts.
"""

import logging
import ssl
from dataclasses import dataclass, field

from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.event_bus import Event, EventBus
from acapy_agent.core.profile import Profile
from acapy_agent.core.util import SHUTDOWN_EVENT_PATTERN, STARTUP_EVENT_PATTERN
from aiohttp import web

from .config import Config

LOGGER = logging.getLogger(__name__)

# The ACA-Py root profile, set on the app at startup, so handlers can open
# storage sessions (for example the fetch cache in Askar)
PROFILE_KEY = web.AppKey("profile", Profile)

# The plugin configuration, set on the app at startup
CONFIG_KEY = web.AppKey("config", Config)


@dataclass
class PublicServer:
    """The shared app and, once started, its runner."""

    app: web.Application = field(default_factory=web.Application)
    runner: web.AppRunner | None = None


def public_app(context: InjectionContext) -> web.Application:
    """Return the shared app, creating it on first use.

    The first call binds the server in the injection context and subscribes
    to ACA-Py's startup and shutdown events to start and stop it.
    """
    server = context.inject_or(PublicServer)
    if server is None:
        server = PublicServer()
        context.injector.bind_instance(PublicServer, server)
        event_bus = context.inject_or(EventBus)
        if event_bus is None:
            LOGGER.warning(
                "No event bus: the w3c_vc_implementation public server will not start."
            )
        else:

            async def on_startup(profile: Profile, event: Event):
                config = Config.from_settings(profile.settings)
                server.app[PROFILE_KEY] = profile
                server.app[CONFIG_KEY] = config
                server.runner = await start(config, server.app)

            async def on_shutdown(profile: Profile, event: Event):
                if server.runner is not None:
                    await stop(server.runner)
                    server.runner = None

            event_bus.subscribe(STARTUP_EVENT_PATTERN, on_startup)
            event_bus.subscribe(SHUTDOWN_EVENT_PATTERN, on_shutdown)
    return server.app


async def start(config: Config, app: web.Application) -> web.AppRunner:
    """Start the public server on the configured host and port."""
    ssl_context = None
    if config.tls:
        ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_context.load_cert_chain(config.tls_cert, config.tls_key)
    else:
        LOGGER.warning(
            "w3c_vc_implementation public server has no TLS certificate: serving "
            "plain HTTP. DID Resolution 9.1 requires TLS; terminate it in front of "
            "this server."
        )
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(
        runner, host=config.host, port=config.port, ssl_context=ssl_context
    )
    await site.start()
    LOGGER.info(
        "w3c_vc_implementation public server listening on %s://%s:%d",
        "https" if config.tls else "http",
        config.host,
        config.port,
    )
    return runner


async def stop(runner: web.AppRunner):
    """Stop the public server."""
    await runner.cleanup()
