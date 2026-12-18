"""JSON bodies and RFC 9457 problem details for the console's endpoints."""

import functools
import json

from aiohttp import web

from .agent import AgentError

JSON = "application/json"
ABOUT_BLANK = "about:blank"


class Problem(Exception):
    """A request the console refuses (400 by default)."""

    def __init__(self, detail: str, *, status: int = 400, title: str = "Bad Request"):
        """Create the error."""
        super().__init__(detail)
        self.detail = detail
        self.status = status
        self.title = title


def json_response(body, status: int = 200, headers: dict | None = None) -> web.Response:
    """A JSON response."""
    return web.Response(
        body=json.dumps(body).encode("utf-8"),
        status=status,
        headers={"Content-Type": JSON, **(headers or {})},
    )


def problem_response(status: int, title: str, detail: str) -> web.Response:
    """An RFC 9457 problem details body."""
    return json_response(
        {"type": ABOUT_BLANK, "title": title, "detail": detail, "status": status},
        status,
    )


def handler(function):
    """Answer Problem with its status, and an unreachable agent with 502."""

    @functools.wraps(function)
    async def wrapper(request: web.Request) -> web.Response:
        try:
            return await function(request)
        except Problem as error:
            return problem_response(error.status, error.title, error.detail)
        except AgentError as error:
            return problem_response(502, "Bad Gateway", str(error))

    return wrapper


async def read_json(request: web.Request) -> dict:
    """The request body as a JSON object; Problem otherwise."""
    raw = await request.read()
    if not raw:
        raise Problem("the request has no body")
    if request.content_type != JSON:
        raise Problem(f"the request Content-Type is {request.content_type!r}, not {JSON}")
    try:
        body = json.loads(raw)
    except ValueError as error:
        raise Problem(f"the request body is not JSON: {error}") from error
    if not isinstance(body, dict):
        raise Problem("the request body is not a JSON object")
    return body


def only_keys(value: dict, allowed: set[str], where: str) -> None:
    """Refuse properties the endpoint does not understand."""
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise Problem(
            f"{where} has properties this endpoint does not understand: "
            + ", ".join(unknown)
        )
