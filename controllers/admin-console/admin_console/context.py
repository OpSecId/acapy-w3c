"""What the console's handlers share, kept on the aiohttp app."""

from aiohttp import web

from .agent import Agent
from .index import Index
from .settings import Settings
from .storage import Storage

SETTINGS_KEY = web.AppKey("settings", Settings)
STORAGE_KEY = web.AppKey("storage", Storage)
AGENT_KEY = web.AppKey("agent", Agent)
INDEX_KEY = web.AppKey("index", Index)


def settings(request: web.Request) -> Settings:
    """The console's settings."""
    return request.app[SETTINGS_KEY]


def storage(request: web.Request) -> Storage:
    """The console's SQLite file."""
    return request.app[STORAGE_KEY]


def agent(request: web.Request) -> Agent:
    """The agent client."""
    return request.app[AGENT_KEY]


def index(request: web.Request) -> Index:
    """The index of the agent's records."""
    return request.app[INDEX_KEY]
