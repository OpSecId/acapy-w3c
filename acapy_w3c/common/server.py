"""Public HTTP server shared by every spec.

The W3C endpoints run on their own aiohttp server, separate from the ACA-Py
admin API, so clients do not need the admin API key. The server starts on the
ACA-Py startup event and stops on the shutdown event. Each spec version adds
its routes to it.
"""

from aiohttp import web

from .config import Config


async def start(config: Config, app: web.Application) -> web.AppRunner:
    """Start the public server on the configured host and port."""
    raise NotImplementedError


async def stop(runner: web.AppRunner):
    """Stop the public server."""
    raise NotImplementedError
