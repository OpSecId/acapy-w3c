"""HTTP helpers shared by the VCALM services.

Spec: VCALM v1.0, 2.4 Configurations
https://www.w3.org/TR/vcalm/#configurations

- Content Serialization: "All entity bodies in requests and responses ...
  MUST be serialized as JSON and include the Content-Type header with a media
  type value of application/json."
- Options: "Implementations MUST throw an error if an endpoint receives data,
  options, or option values that it does not understand or know how to
  process."
"""

import json

from aiohttp import web

from ....common.config import Config
from ....common.server import CONFIG_KEY, PROFILE_KEY
from ....common.store import MemoryBackend, Store

JSON = "application/json"
STORE_KEY = web.AppKey("vcalm_store_memory", MemoryBackend)
# Set on the dashboard server's app: the VCALM handlers run there too
DASHBOARD_KEY = web.AppKey("vcalm_dashboard", bool)


# VCALM 3.8: "https://www.w3.org/TR/vcalm#UNKNOWN_OPTION_PROVIDED: An option
# that is unknown to the implementation was provided to the API call."
UNKNOWN_OPTION_PROVIDED = "https://www.w3.org/TR/vcalm#UNKNOWN_OPTION_PROVIDED"
# RFC 9457 4.2.1: "about:blank ... the problem has no additional semantics
# beyond that of the HTTP status code"
ABOUT_BLANK = "about:blank"


class BadRequest(Exception):
    """A request the endpoint refuses with a 4xx (400 by default)."""

    def __init__(
        self,
        detail: str,
        *,
        status: int = 400,
        title: str = "Bad Request",
        type: str = ABOUT_BLANK,
    ):
        """Create the error."""
        super().__init__(detail)
        self.detail = detail
        self.status = status
        self.title = title
        self.type = type

    def problem(self) -> dict:
        """The RFC 9457 problem details map."""
        return {"type": self.type, "title": self.title, "detail": self.detail}


def json_response(body, status: int = 200) -> web.Response:
    """A JSON response with Content-Type application/json."""
    return web.Response(
        body=json.dumps(body).encode("utf-8"),
        status=status,
        headers={"Content-Type": JSON},
    )


def problem_response(error: BadRequest) -> web.Response:
    """An RFC 9457 problem details body.

    VCALM 3.8: "The type key MUST be present and its value MUST be a URL".
    VCALM 2.4 requires the application/json media type for every body, so it
    is used rather than application/problem+json.
    """
    body = {**error.problem(), "status": error.status}
    return json_response(body, error.status)


async def read_json(request: web.Request, *, allow_empty: bool = False) -> dict:
    """The request body as a JSON object; BadRequest otherwise."""
    media_type = request.content_type
    raw = await request.read()
    if not raw:
        if allow_empty:
            return {}
        raise BadRequest("the request has no body")
    if media_type != JSON:
        raise BadRequest(f"the request Content-Type is {media_type!r}, not {JSON}")
    try:
        body = json.loads(raw)
    except ValueError as error:
        raise BadRequest(f"the request body is not JSON: {error}") from error
    if not isinstance(body, dict):
        raise BadRequest("the request body is not a JSON object")
    return body


def only_keys(value: dict, allowed: set[str], where: str, *, option=False) -> None:
    """Refuse keys an endpoint does not understand (VCALM 2.4)."""
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise BadRequest(
            f"{where} has properties this endpoint does not understand: "
            + ", ".join(unknown),
            title="UNKNOWN_OPTION_PROVIDED" if option else "Bad Request",
            type=UNKNOWN_OPTION_PROVIDED if option else ABOUT_BLANK,
        )


def options_of(body: dict, allowed: set[str]) -> dict:
    """The options object of a body, checked against the understood options."""
    options = body.get("options", {})
    if options is None:
        options = {}
    if not isinstance(options, dict):
        raise BadRequest("options is not an object")
    only_keys(options, allowed, "options", option=True)
    return options


def store(request: web.Request) -> Store:
    """The record store: Askar with a profile, else memory kept on the app."""
    app = request.app
    memory = app.get(STORE_KEY)
    if memory is None:
        memory = MemoryBackend()
        app[STORE_KEY] = memory
    return Store(app.get(PROFILE_KEY), memory)


def config(request: web.Request) -> Config:
    """The plugin configuration (defaults when the server was not started by ACA-Py)."""
    found = request.app.get(CONFIG_KEY)
    return found if found is not None else Config(host="0.0.0.0", port=8080)


def handler(function):
    """Turn BadRequest into a 4xx problem details response."""

    async def wrapper(request: web.Request) -> web.Response:
        try:
            return await function(request)
        except BadRequest as error:
            return problem_response(error)

    wrapper.__name__ = function.__name__
    wrapper.__doc__ = function.__doc__
    return wrapper
