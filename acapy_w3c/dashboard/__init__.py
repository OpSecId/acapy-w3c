"""A dashboard for one VCALM implementation, on its own port.

When ``dashboard.port`` is set, a second public server serves the
dashboard page and the VCALM API of the plugin's instances, at short paths
and at the per-instance ones (see ``routes``), with did:key sign-in and
signed permission grants (see ``auth``). It shares the plugin's profile and
records, so what is made from the dashboard is the plugin's own.

URLs that the dashboard hands out (workflows, exchanges, interaction URLs,
status lists) use the dashboard's base URL.
"""

import dataclasses
import logging

from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.event_bus import Event, EventBus
from acapy_agent.core.profile import Profile
from acapy_agent.core.util import SHUTDOWN_EVENT_PATTERN, STARTUP_EVENT_PATTERN
from aiohttp import web

from ..common.config import Config
from ..common.server import CONFIG_KEY, PROFILE_KEY, public_app, start, stop
from ..common.store import MemoryBackend
from ..specs.vcalm.v1_0.http import DASHBOARD_KEY, STORE_KEY
from . import routes

LOGGER = logging.getLogger(__name__)


def dashboard_config(config: Config) -> Config:
    """The configuration the dashboard runs with: its own port, URL and TLS."""
    tls_cert, tls_key = config.dashboard_tls
    return dataclasses.replace(
        config,
        port=int(config.dashboard["port"]),
        tls_cert=tls_cert,
        tls_key=tls_key,
        base_url=config.dashboard_url,
        plugin_url=config.public_url,
    )


def build_app(config: Config, profile: Profile | None, public: web.Application):
    """The dashboard app, sharing the public app's records."""
    app = web.Application()
    if profile is not None:
        app[PROFILE_KEY] = profile
    app[CONFIG_KEY] = dashboard_config(config)
    app[DASHBOARD_KEY] = True
    # Without a profile, records are kept in memory: share them
    memory = public.get(STORE_KEY)
    if memory is None:
        memory = MemoryBackend()
        public[STORE_KEY] = memory
    app[STORE_KEY] = memory
    routes.register(app)
    return app


async def setup(context: InjectionContext):
    """Start the dashboard with ACA-Py when ``dashboard.port`` is set."""
    public = public_app(context)
    event_bus = context.inject_or(EventBus)
    if event_bus is None:
        return
    runner = None

    async def on_startup(profile: Profile, event: Event):
        nonlocal runner
        config = Config.from_settings(profile.settings)
        if config.dashboard_url is None:
            return
        app = build_app(config, profile, public)
        runner = await start(app[CONFIG_KEY], app)
        LOGGER.info("acapy_w3c dashboard at %s", config.dashboard_url)

    async def on_shutdown(profile: Profile, event: Event):
        nonlocal runner
        if runner is not None:
            await stop(runner)
            runner = None

    event_bus.subscribe(STARTUP_EVENT_PATTERN, on_startup)
    event_bus.subscribe(SHUTDOWN_EVENT_PATTERN, on_shutdown)
