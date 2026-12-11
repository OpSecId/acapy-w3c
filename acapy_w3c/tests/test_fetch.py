"""Tests for the shared HTTPS fetcher (webvh_cache.fetch_text)."""

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from acapy_w3c.specs.did_resolution.v1_0.methods.webvh_cache import (
    FetchError,
    fetch_text,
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
    text = await fetch_text(str(server.make_url("/did.json")), 1000)
    assert text == '{"id": "did:web:example.com"}'


async def test_fetch_text_refuses_redirect(server):
    with pytest.raises(FetchError) as raised:
        await fetch_text(str(server.make_url("/moved/did.json")), 1000)
    assert raised.value.status == 302
    assert "http://elsewhere.example/did.json not followed" in str(raised.value)
