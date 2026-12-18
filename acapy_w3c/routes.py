"""Admin API routes of the plugin, loaded by ACA-Py with ``--plugin acapy_w3c``.

ACA-Py adds a plugin's admin routes from its ``routes`` module
(``register`` and ``post_process_routes``). The specs' own endpoints are
on the plugin's public server; these are administration endpoints.
"""

from aiohttp import web

from .specs.vcalm.v1_0 import admin as vcalm_admin


async def register(app: web.Application) -> None:
    """Add the plugin's admin routes."""
    await vcalm_admin.register(app)


def post_process_routes(app: web.Application) -> None:
    """Amend the admin Swagger."""
    vcalm_admin.post_process_routes(app)
