"""Tests for the shared HTTPS fetcher (webvh_cache.fetch_text)."""

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from w3c_vc_implementation.common.config import Config
from w3c_vc_implementation.specs.did_resolution.v1_0.methods.webvh_cache import (
    BlockedAddress,
    FetchError,
    PublicResolver,
    fetch_text,
    public_address,
)


@pytest.fixture
async def server():
    app = web.Application()

    async def doc(request):
        return web.Response(text='{"id": "did:web:example.com"}')

    async def moved(request):
        raise web.HTTPFound("http://elsewhere.example/did.json")

    app.router.add_get("/did.json", doc)
    app.router.add_get("/moved/did.json", moved)
    async with TestServer(app) as test_server:
        yield test_server


async def test_fetch_text_reads_body(server):
    # the test server listens on loopback, so private hosts must be allowed
    text = await fetch_text(
        str(server.make_url("/did.json")), 1000, allow_private_hosts=True
    )
    assert text == '{"id": "did:web:example.com"}'


async def test_fetch_text_refuses_redirect(server):
    with pytest.raises(FetchError) as raised:
        await fetch_text(
            str(server.make_url("/moved/did.json")), 1000, allow_private_hosts=True
        )
    assert raised.value.status == 302
    assert "http://elsewhere.example/did.json not followed" in str(raised.value)


@pytest.mark.parametrize(
    "address, public",
    [
        ("8.8.8.8", True),
        ("2001:4860::8888", True),
        ("127.0.0.1", False),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),  # cloud metadata
        ("100.64.0.1", False),  # shared (CGNAT)
        ("0.0.0.0", False),
        ("224.0.0.1", False),  # multicast
        ("::1", False),
        ("fe80::1", False),
        ("fd00::1", False),
        ("::ffff:127.0.0.1", False),  # IPv4-mapped loopback
        ("::ffff:8.8.8.8", True),
    ],
)
def test_public_address(address, public):
    assert public_address(address) is public


class FakeResolver:
    def __init__(self, addresses):
        self.addresses = addresses

    async def resolve(self, host, port=0, family=0):
        return [
            {
                "hostname": host,
                "host": a,
                "port": port,
                "family": family,
                "proto": 0,
                "flags": 0,
            }
            for a in self.addresses
        ]

    async def close(self):
        pass


async def test_resolver_returns_public_addresses():
    results = await PublicResolver(FakeResolver(["93.184.215.14"])).resolve(
        "example.com", 443
    )
    assert [r["host"] for r in results] == ["93.184.215.14"]


async def test_resolver_refuses_any_private_address():
    # one private address among public ones is enough to refuse the host
    resolver = PublicResolver(FakeResolver(["93.184.215.14", "10.0.0.5"]))
    with pytest.raises(BlockedAddress, match="10.0.0.5"):
        await resolver.resolve("example.com", 443)


async def test_fetch_text_refuses_private_ip_literal(server):
    with pytest.raises(FetchError, match="not a public address"):
        await fetch_text(str(server.make_url("/did.json")), 1000)


async def test_fetch_text_refuses_ipv6_loopback_literal():
    with pytest.raises(FetchError, match="not a public address"):
        await fetch_text("https://[::1]:8443/did.json", 1000)


async def test_fetch_text_refuses_host_resolving_to_loopback(server):
    # "localhost" goes through the resolver (no network needed)
    url = f"http://localhost:{server.port}/did.json"
    with pytest.raises(FetchError, match="not a public address"):
        await fetch_text(url, 1000)
    assert await fetch_text(url, 1000, allow_private_hosts=True)


def test_config_allow_private_hosts(monkeypatch):
    monkeypatch.delenv("ACAPY_W3C_ALLOW_PRIVATE_HOSTS", raising=False)
    assert Config.from_settings({}).allow_private_hosts is False
    monkeypatch.setenv("ACAPY_W3C_ALLOW_PRIVATE_HOSTS", "true")
    assert Config.from_settings({}).allow_private_hosts is True
    monkeypatch.setenv("ACAPY_W3C_ALLOW_PRIVATE_HOSTS", "no")
    assert Config.from_settings({}).allow_private_hosts is False
    settings = {"plugin_config": {"w3c-vc-implementation": {"allow_private_hosts": True}}}
    assert Config.from_settings(settings).allow_private_hosts is True
