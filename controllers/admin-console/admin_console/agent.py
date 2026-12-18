"""The console's client for the agent: its VCALM API and its admin API.

The VCALM API is called as any coordinator calls it (VCALM v1.0, 2.2
Services), with an OAuth 2.0 Bearer token from the plugin's token endpoint
(client credentials grant, RFC 6749 4.4) when a client is configured. The
token is kept until shortly before it expires, and fetched again once if
the agent answers 401. With ``ROOT_CONTROLLER_SEED`` the console instead
signs each call to an instance as the root controller (``zcap``).

The admin API gives the list endpoints the index is built from
(``/w3c/vcalm/*``). With multitenancy, the tenant's token selects the
tenant's wallet.
"""

import base64
import binascii
import json
import logging
import time
from dataclasses import dataclass

import aiohttp
from yarl import URL

from .settings import Settings
from .zcap import RootController

LOGGER = logging.getLogger(__name__)

TIMEOUT = aiohttp.ClientTimeout(total=30)
# Fetch a new token this many seconds before the old one expires
TOKEN_MARGIN = 30
BASE_TENANT = "base"


class AgentError(Exception):
    """The agent did not answer, or answered something unusable."""


@dataclass
class Reply:
    """An answer of the agent."""

    status: int
    body: bytes
    content_type: str
    location: str | None = None

    def json(self):
        """The body as JSON, or None."""
        try:
            return json.loads(self.body) if self.body else None
        except ValueError:
            return None

    @property
    def ok(self) -> bool:
        """Whether the status is 2xx."""
        return 200 <= self.status < 300


def jwt_claims(token: str) -> dict:
    """The claims of a JWT, unverified (only to label the tenant)."""
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError, binascii.Error):
        return {}


class Agent:
    """Calls to one agent (or one tenant of it)."""

    def __init__(self, settings: Settings, session: aiohttp.ClientSession):
        """Use the settings' agent through the session."""
        self.settings = settings
        self.session = session
        self._token: str | None = None
        self._token_expires = 0.0
        self._tenant_token = settings.tenant_token
        self.root = RootController(settings.root_seed) if settings.root_seed else None

    @property
    def tenant(self) -> str:
        """The wallet the console indexes: a tenant's wallet id, or ``base``."""
        if self.settings.wallet_id:
            return self.settings.wallet_id
        if self._tenant_token:
            return str(jwt_claims(self._tenant_token).get("wallet_id") or BASE_TENANT)
        return BASE_TENANT

    # URLs

    def internal(self, url: str) -> str:
        """An agent URL as written in records, as the console reaches it."""
        public = self.settings.agent_public_url
        if url == public or url.startswith(public + "/"):
            return self.settings.agent_url + url[len(public) :]
        return url

    def public(self, path: str) -> str:
        """The public URL of a path of the agent's server."""
        return self.settings.agent_public_url + path

    # Requests

    async def _send(self, method: str, url: str, headers: dict, **kwargs) -> Reply:
        try:
            async with self.session.request(
                method, url, headers=headers, allow_redirects=False, **kwargs
            ) as response:
                return Reply(
                    response.status,
                    await response.read(),
                    response.headers.get("Content-Type", ""),
                    response.headers.get("Location"),
                )
        except (aiohttp.ClientError, TimeoutError) as error:
            LOGGER.warning("%s %s failed: %s", method, url, error)
            raise AgentError(f"the agent did not answer: {error}") from error

    async def _token_header(self, fresh: bool = False) -> dict:
        if not self.settings.client_id:
            return {}
        if fresh or self._token is None or time.time() >= self._token_expires:
            await self._fetch_token()
        return {"Authorization": f"Bearer {self._token}"}

    async def _fetch_token(self) -> None:
        reply = await self._send(
            "POST",
            self.settings.agent_url + "/oauth2/token",
            {"Accept": "application/json"},
            data={"grant_type": "client_credentials"},
            auth=aiohttp.BasicAuth(self.settings.client_id, self.settings.client_secret),
        )
        data = reply.json()
        if not reply.ok or not isinstance(data, dict) or "access_token" not in data:
            raise AgentError(f"the agent refused a token ({reply.status})")
        self._token = data["access_token"]
        lifetime = float(data.get("expires_in", 300))
        self._token_expires = time.time() + max(lifetime - TOKEN_MARGIN, 1)

    async def vcalm(
        self,
        method: str,
        path_or_url: str,
        json_body=None,
        accept: str = "application/json",
    ) -> Reply:
        """Call the VCALM API: a path of the agent's server, or a URL of it."""
        url = (
            self.internal(path_or_url)
            if path_or_url.startswith(("http://", "https://"))
            else self.settings.agent_url + path_or_url
        )
        if self.root is not None:
            return await self._invoke(method, url, json_body, accept)
        kwargs = {} if json_body is None else {"json": json_body}
        headers = {"Accept": accept, **await self._token_header()}
        reply = await self._send(method, url, headers, **kwargs)
        if reply.status == 401 and self.settings.client_id:
            headers.update(await self._token_header(fresh=True))
            reply = await self._send(method, url, headers, **kwargs)
        return reply

    async def _invoke(self, method: str, url: str, json_body, accept: str) -> Reply:
        """Call as the root controller, invoking the instance's root capability."""
        body = None if json_body is None else json.dumps(json_body).encode()
        # Sign the path as aiohttp sends it (yarl normalizes the quoting)
        public = self.settings.agent_public_url
        target = public + URL(url).raw_path_qs
        headers = {"Accept": accept, **self.root.headers(method, target, public, body)}
        kwargs = {} if body is None else {"data": body}
        return await self._send(method, url, headers, **kwargs)

    async def _admin_headers(self, fresh: bool = False) -> dict:
        headers = {"Accept": "application/json"}
        if self.settings.admin_api_key:
            headers["x-api-key"] = self.settings.admin_api_key
        if self.settings.wallet_id and (fresh or self._tenant_token is None):
            await self._fetch_tenant_token()
        if self._tenant_token:
            headers["Authorization"] = f"Bearer {self._tenant_token}"
        return headers

    async def _fetch_tenant_token(self) -> None:
        reply = await self._send(
            "POST",
            f"{self.settings.agent_admin_url}/multitenancy/wallet/"
            f"{self.settings.wallet_id}/token",
            {
                "Accept": "application/json",
                **(
                    {"x-api-key": self.settings.admin_api_key}
                    if self.settings.admin_api_key
                    else {}
                ),
            },
            json={"wallet_key": self.settings.wallet_key},
        )
        data = reply.json()
        if not reply.ok or not isinstance(data, dict) or "token" not in data:
            raise AgentError(f"the agent refused a tenant token ({reply.status})")
        self._tenant_token = data["token"]

    async def admin_get(self, path: str, params: dict | None = None):
        """GET an admin API path; its JSON, or AgentError."""
        url = self.settings.agent_admin_url + path
        reply = await self._send("GET", url, await self._admin_headers(), params=params)
        if reply.status == 401 and self.settings.wallet_id:
            headers = await self._admin_headers(fresh=True)
            reply = await self._send("GET", url, headers, params=params)
        if not reply.ok:
            raise AgentError(f"GET {path} answered {reply.status}")
        return reply.json()

    async def admin_list(self, path: str, page_size: int = 1000, **params) -> list:
        """Every result of an admin list endpoint, page by page."""
        results = []
        offset = 0
        while True:
            query = {**params, "limit": page_size, "offset": offset}
            data = await self.admin_get(path, query)
            page = (data or {}).get("results") or []
            results.extend(page)
            if len(page) < page_size:
                return results
            offset += page_size
