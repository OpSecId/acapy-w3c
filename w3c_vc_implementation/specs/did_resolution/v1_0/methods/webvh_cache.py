"""Cache of the files a did:webvh resolution fetches, stored in Askar.

Resolving a did:webvh DID reads its DID log (``did.jsonl``) and, when the
DID uses witnesses, its witness file (``did-witness.json``) from the web.
This cache keeps each fetched file as an ACA-Py storage record (Askar), keyed
by its URL, so every resolution of a DID within the cache time (any version,
any Accept) reuses one fetch. The log is still verified on every resolution.

- A fetched file is kept for the DID's ``ttl`` parameter (set after the log
  is read, see ``set_ttl``), capped by ``cache_max_ttl``. Until then it is
  kept for ``cache_max_ttl``.
- A failed fetch (HTTP error, network error, file too large) is kept for
  ``cache_negative_ttl``, so a bad DID cannot cause a fetch per request.
- Concurrent requests for one URL share a single fetch.
- At most ``cache_max_entries`` files are kept: expired records go first,
  then the least recently fetched.
"""

import asyncio
import hashlib
import ipaddress
import json
import logging
import socket
import time
from collections.abc import Awaitable, Callable

import aiohttp
from acapy_agent.core.profile import Profile
from acapy_agent.storage.base import BaseStorage
from acapy_agent.storage.error import StorageNotFoundError
from acapy_agent.storage.record import StorageRecord
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.resolver import DefaultResolver
from yarl import URL

from .....common.config import Config

LOGGER = logging.getLogger(__name__)

RECORD_TYPE = "w3c_vc_implementation_fetch_cache"
FETCH_TIMEOUT = aiohttp.ClientTimeout(total=15)


class FetchError(Exception):
    """A fetch failed: an HTTP error status, a network error or a size limit."""

    def __init__(self, message: str, status: int | None = None):
        """Store the message and the HTTP status, if any."""
        super().__init__(message)
        self.status = status


Fetcher = Callable[[str, int], Awaitable[str]]


class BlockedAddress(OSError):
    """A host resolved to an address that is not public."""


def public_address(address: str) -> bool:
    """Whether an IP address is a public (global unicast) address.

    Loopback, private, link-local, shared (CGNAT), reserved, unspecified and
    multicast addresses are not public; an IPv4-mapped IPv6 address is judged
    by its IPv4 address.
    """
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


class PublicResolver(AbstractResolver):
    """Resolve host names, refusing any that has a non-public address.

    The connection is made to the addresses returned here, so the address
    that was checked is the one connected to (no DNS rebinding in between).
    """

    def __init__(self, inner: AbstractResolver | None = None):
        """Wrap aiohttp's default resolver, or the one given."""
        self._inner = inner or DefaultResolver()

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        """Resolve host; raise BlockedAddress if any address is not public."""
        results = await self._inner.resolve(host, port, family)
        for result in results:
            if not public_address(result["host"]):
                raise BlockedAddress(
                    f"{host} resolves to {result['host']}, which is not a public address"
                )
        return results

    async def close(self):
        """Close the wrapped resolver."""
        await self._inner.close()


async def fetch_text(
    url: str, max_bytes: int, *, allow_private_hosts: bool = False
) -> str:
    """GET a URL and return its body as UTF-8 text, at most max_bytes long.

    Redirects are not followed: a DID's files are read from the URL its DID
    names, so a redirect (which could leave HTTPS or the DID's host) is a
    failed fetch.

    Unless allow_private_hosts is set, only public addresses are fetched: a
    DID names its own host, so without this check a DID could make the
    resolver request internal services (server-side request forgery).
    """
    connector = None
    if not allow_private_hosts:
        host = (URL(url).host or "").strip("[]")
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        # aiohttp does not call the resolver for an IP address, so check it here
        if literal is not None and not public_address(str(literal)):
            raise FetchError(f"{host} is not a public address")
        connector = aiohttp.TCPConnector(resolver=PublicResolver())
    try:
        async with aiohttp.ClientSession(
            timeout=FETCH_TIMEOUT, connector=connector
        ) as session:
            async with session.get(url, allow_redirects=False) as response:
                if 300 <= response.status < 400:
                    raise FetchError(
                        f"HTTP {response.status} fetching {url}: redirect to "
                        f"{response.headers.get('Location', '(none)')} not followed",
                        response.status,
                    )
                if not response.ok:
                    raise FetchError(
                        f"HTTP {response.status} fetching {url}", response.status
                    )
                body = await response.content.read(max_bytes + 1)
                if len(body) > max_bytes:
                    raise FetchError(f"{url} is larger than {max_bytes} bytes")
                return body.decode("utf-8")
    except aiohttp.ClientConnectorError as error:
        if isinstance(error.os_error, BlockedAddress):
            raise FetchError(str(error.os_error)) from error
        raise FetchError(f"error fetching {url}: {error!r}") from error
    except (aiohttp.ClientError, asyncio.TimeoutError, UnicodeDecodeError) as error:
        raise FetchError(f"error fetching {url}: {error!r}") from error


def _now() -> float:
    return time.time()


def _stamp(seconds: float) -> str:
    """A time as a fixed-width tag value, so string order is time order."""
    return f"{int(seconds):012d}"


# Fetches in progress, by URL, shared by concurrent requests
_IN_FLIGHT: dict[str, asyncio.Future] = {}


class FetchCache:
    """Fetch files over HTTPS, keeping them in ACA-Py storage (Askar).

    Without a profile nothing is stored: each ``get`` fetches, though
    concurrent requests for one URL still share a fetch.
    """

    def __init__(
        self,
        profile: Profile | None,
        config: Config | None = None,
        fetcher: Fetcher | None = None,
        clock: Callable[[], float] = _now,
    ):
        """Use the profile's storage and the cache settings in config."""
        self.profile = profile
        if config is None:
            config = (
                Config.from_settings(profile.settings)
                if profile
                else Config(host="", port=0)
            )
        self.config = config
        self.fetcher = fetcher
        self.clock = clock

    @staticmethod
    def record_id(url: str) -> str:
        """The storage record id for a URL."""
        return hashlib.sha256(url.encode()).hexdigest()

    async def get(self, url: str) -> str:
        """Return the file at url, from the cache or fetched.

        Raises FetchError for a failed fetch, cached or not.
        """
        record = await self._read(url)
        if record and float(record.tags["expires"]) > self.clock():
            return self._unpack(record)

        if url in _IN_FLIGHT:
            text, error = await asyncio.shield(_IN_FLIGHT[url])
        else:
            future = asyncio.get_running_loop().create_future()
            _IN_FLIGHT[url] = future
            try:
                text, error = await self._fetch_and_store(url)
                future.set_result((text, error))
            except BaseException as unexpected:
                future.set_exception(unexpected)
                raise
            finally:
                _IN_FLIGHT.pop(url, None)
                # retrieve an unread exception so it is not logged as unhandled
                if future.done() and not future.cancelled():
                    future.exception()
        if error:
            raise error
        return text

    async def set_ttl(self, url: str, ttl: int | None):
        """Keep a cached file for ttl seconds from its fetch, capped by the max."""
        if not self.profile or ttl is None:
            return
        record = await self._read(url)
        if not record or record.tags.get("status") != "ok":
            return
        keep = max(0, min(int(ttl), self.config.cache_max_ttl))
        expires = _stamp(float(record.tags["fetched"]) + keep)
        if expires == record.tags["expires"]:
            return
        async with self.profile.session() as session:
            storage = session.inject(BaseStorage)
            await storage.update_record(
                record, record.value, {**record.tags, "expires": expires}
            )

    async def _fetch_and_store(self, url: str) -> tuple[str | None, FetchError | None]:
        fetched_at = self.clock()
        try:
            if self.fetcher is not None:
                text = await self.fetcher(url, self.config.max_fetch_bytes)
            else:
                text = await fetch_text(
                    url,
                    self.config.max_fetch_bytes,
                    allow_private_hosts=self.config.allow_private_hosts,
                )
            error = None
            keep = self.config.cache_max_ttl
            value = {"text": text}
        except FetchError as failure:
            text, error = None, failure
            keep = self.config.cache_negative_ttl
            value = {"error": str(failure), "status": failure.status}
        LOGGER.info("Fetched %s: %s", url, "ok" if error is None else f"failed ({error})")
        if self.profile:
            tags = {
                "url": url,
                "status": "ok" if error is None else "error",
                "fetched": _stamp(fetched_at),
                "expires": _stamp(fetched_at + keep),
            }
            await self._store(url, json.dumps(value), tags)
        return text, error

    async def _read(self, url: str) -> StorageRecord | None:
        if not self.profile:
            return None
        async with self.profile.session() as session:
            storage = session.inject(BaseStorage)
            try:
                return await storage.get_record(RECORD_TYPE, self.record_id(url))
            except StorageNotFoundError:
                return None

    async def _store(self, url: str, value: str, tags: dict):
        async with self.profile.transaction() as txn:
            storage = txn.inject(BaseStorage)
            record_id = self.record_id(url)
            try:
                existing = await storage.get_record(RECORD_TYPE, record_id)
            except StorageNotFoundError:
                await storage.add_record(
                    StorageRecord(RECORD_TYPE, value, tags, record_id)
                )
                await self._prune(storage, keep_id=record_id)
            else:
                await storage.update_record(existing, value, tags)
            await txn.commit()

    async def _prune(self, storage: BaseStorage, keep_id: str):
        """Drop records over cache_max_entries: expired first, then oldest."""
        records = await storage.find_all_records(RECORD_TYPE)
        excess = len(records) - self.config.cache_max_entries
        if excess <= 0:
            return
        now = _stamp(self.clock())
        candidates = sorted(
            (r for r in records if r.id != keep_id),
            key=lambda r: (r.tags["expires"] > now, r.tags["fetched"]),
        )
        for record in candidates[:excess]:
            await storage.delete_record(record)

    @staticmethod
    def _unpack(record: StorageRecord) -> str:
        value = json.loads(record.value)
        if "error" in value:
            raise FetchError(value["error"], value.get("status"))
        return value["text"]
