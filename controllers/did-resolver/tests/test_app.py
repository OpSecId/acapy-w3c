import json
from urllib.parse import unquote

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from yarl import URL

from did_resolver import app as resolver
from did_resolver.app import Settings, build_app

P256 = "did:key:zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv"
RESULT = "application/did-resolution"


async def fake_resolve(request):
    """A stand-in for the agent: echo what reached it."""
    did = request.match_info["did"]
    status = {"did:example:missing": 404, "did:example:gone": 410}.get(did, 200)
    body = {
        "raw_path": request.rel_url.raw_path,
        "raw_query": request.rel_url.raw_query_string,
        "accept": request.headers.get("Accept"),
    }
    return web.Response(
        status=status,
        body=json.dumps(body).encode(),
        headers={"Content-Type": RESULT, "X-Agent-Only": "1"},
    )


@pytest.fixture
async def agent():
    app = web.Application()
    app.add_routes([web.get("/1.0/identifiers/{did:.+}", fake_resolve)])
    async with TestServer(app) as server:
        yield server


@pytest.fixture
async def client(agent):
    settings = Settings(agent_url=str(agent.make_url("")).rstrip("/"))
    async with TestClient(TestServer(build_app(settings))) as client:
        yield client


async def raw_get(client, path, **kwargs):
    """GET a path exactly as written: the client would normalize %3A and %2e."""
    url = URL(str(client.make_url("")).rstrip("/") + path, encoded=True)
    return await client.session.get(url, **kwargs)


async def ui_page(**settings):
    app = build_app(Settings(agent_url="http://agent.invalid", **settings))
    async with TestClient(TestServer(app)) as client:
        rv = await client.get("/")
        return rv, await rv.text()


# Settings


def test_settings_from_env():
    settings = Settings.from_env(
        {
            "AGENT_VCALM_URL": "http://agent:8080/",
            "PORT": "9000",
            "RESOLVER_TITLE": "DID Observer",
            "RESOLVER_ACCENT": "#0E8FA3",
        }
    )
    assert settings.agent_url == "http://agent:8080"
    assert settings.port == 9000 and settings.host == "0.0.0.0"
    assert settings.title == "DID Observer"
    assert settings.tagline == resolver.DEFAULT_TAGLINE
    assert settings.accent == "#0e8fa3"


def test_settings_need_agent_url():
    with pytest.raises(ValueError):
        Settings.from_env({})
    # AGENT_URL is not read
    with pytest.raises(ValueError, match="AGENT_VCALM_URL"):
        Settings.from_env({"AGENT_URL": "http://agent"})


def test_settings_accent_validation(caplog):
    assert (
        Settings.from_env({"AGENT_VCALM_URL": "x", "RESOLVER_ACCENT": "red; x"}).accent
        is None
    )
    assert "not a #rrggbb color" in caplog.text


# Forwarding


async def test_forwards_path_query_and_accept(client):
    rv = await client.get(
        f"/1.0/identifiers/{P256}",
        params={"versionTime": "2020-12-20T19:17:47Z"},
        headers={"Accept": "application/did"},
    )
    assert rv.status == 200
    assert rv.headers["Content-Type"] == RESULT
    assert "X-Agent-Only" not in rv.headers
    body = await rv.json(content_type=None)
    assert body["raw_path"] == f"/1.0/identifiers/{P256}"
    assert body["raw_query"] == "versionTime=2020-12-20T19:17:47Z"
    assert body["accept"] == "application/did"


async def test_forwards_encoded_did_as_sent(client):
    encoded = "did:web:example.com%3A8443"
    rv = await raw_get(client, f"/1.0/identifiers/{encoded}", headers={"Accept": RESULT})
    body = await rv.json(content_type=None)
    assert body["raw_path"] == f"/1.0/identifiers/{encoded}"


async def test_forwards_without_accept(client):
    rv = await client.get(f"/1.0/identifiers/{P256}", skip_auto_headers=["Accept"])
    assert (await rv.json(content_type=None))["accept"] is None


@pytest.mark.parametrize(
    "did, status", [("did:example:missing", 404), ("did:example:gone", 410)]
)
async def test_forwards_agent_status(client, did, status):
    rv = await client.get(f"/1.0/identifiers/{did}", headers={"Accept": RESULT})
    assert rv.status == status


@pytest.mark.parametrize(
    "path", ["/1.0/identifiers/did:x/../../admin", "/1.0/identifiers/did:x/%2e%2e/admin"]
)
async def test_refuses_dot_segments(client, path):
    rv = await raw_get(client, path)
    assert rv.status in (400, 404)
    # never forwarded to the agent
    assert rv.headers.get("Content-Type") != RESULT


async def test_agent_unreachable():
    settings = Settings(agent_url="http://127.0.0.1:9")
    async with TestClient(TestServer(build_app(settings))) as client:
        rv = await client.get(f"/1.0/identifiers/{P256}")
        assert rv.status == 502


# Shortcut


@pytest.mark.parametrize(
    "path, query",
    [
        (P256, {}),
        (P256.replace(":", "%3A"), {}),
        (P256, {"versionTime": "2020-12-20T19:17:47Z"}),
        ("did:example:missing", {}),
    ],
)
async def test_shortcut_matches_identifiers(client, path, query):
    headers = {"Accept": RESULT}
    short = await client.get(f"/{path}", headers=headers, params=query)
    full = await client.get(f"/1.0/identifiers/{path}", headers=headers, params=query)
    assert short.status == full.status
    assert short.headers["Content-Type"] == full.headers["Content-Type"] == RESULT
    assert await short.json(content_type=None) == await full.json(content_type=None)


@pytest.mark.parametrize(
    "headers",
    [
        {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
        {"Accept": "*/*"},
        {"Accept": "application/did"},
        {"Accept": f"application/did;q=1, {RESULT};q=0.5"},
    ],
)
async def test_shortcut_needs_did_resolution_accept(client, headers):
    rv = await client.get(f"/{P256}", headers=headers)
    assert rv.status == 404


async def test_shortcut_no_accept_header(client):
    rv = await client.get(f"/{P256}", skip_auto_headers=["Accept"])
    assert rv.status == 404


async def test_shortcut_only_for_dids(client):
    rv = await client.get("/not-a-did", headers={"Accept": RESULT})
    assert rv.status == 404


def test_parse_accept_orders_by_q():
    assert resolver.parse_accept(f"application/did;q=0.5, {RESULT}") == [
        RESULT,
        "application/did",
    ]
    assert resolver.parse_accept("text/html;q=0") == []


# Page


def csp_hashes_match(page, policy):
    # the policy is computed from the page as served, brand values included
    assert policy == resolver.ui_content_security_policy(page, data_images=True)
    # every inline script (the early theme script and the app) has a hash
    scripts = page.count("<script>")
    script_src = policy.split("script-src ")[1].split(";")[0]
    assert scripts == 2
    assert script_src.count("'sha256-") == scripts


async def test_resolver_ui(client):
    rv = await client.get("/")
    assert rv.status == 200
    assert rv.headers["Content-Type"] == "text/html; charset=utf-8"
    policy = rv.headers["Content-Security-Policy"]
    assert "script-src 'sha256-" in policy and "unsafe-inline" not in policy
    page = await rv.text()
    assert "/1.0/identifiers/" in page
    assert "#did-resolution-metadata" in page and "#did-document-metadata" in page


async def test_resolver_ui_default_brand(client):
    rv = await client.get("/")
    page = await rv.text()
    assert "<title>DID Resolver</title>" in page
    assert "<h1>DID Resolver</h1>" in page
    # the logo and title link back to the landing page, without a DID query
    assert '<a class="home" href="./"' in page
    assert "{{" not in page and "/*{{brand}}*/" not in page
    csp_hashes_match(page, rv.headers["Content-Security-Policy"])


async def test_resolver_ui_custom_brand():
    rv, page = await ui_page(title="DID Observer", tagline="Watch DIDs", accent="#ffcc00")
    assert "<title>DID Observer</title>" in page and "<h1>DID Observer</h1>" in page
    assert "<p>Watch DIDs, following" in page
    # the brand color, lightened in dark mode
    assert (
        ":root { --accent: light-dark(#ffcc00, color-mix(in srgb, #ffcc00 65%, white)); }"
        in page
    )
    csp_hashes_match(page, rv.headers["Content-Security-Policy"])


async def test_resolver_ui_escapes_brand():
    _, page = await ui_page(title='<script>alert("x")</script>')
    assert "<script>alert" not in page
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page


async def test_resolver_ui_favicon(client):
    rv = await client.get("/")
    page = await rv.text()
    icon = page.split('<link rel="icon" type="image/svg+xml" href="')[1].split('"')[0]
    assert icon.startswith("data:image/svg+xml,")
    svg = unquote(icon.split(",", 1)[1])
    assert svg.startswith("<svg") and resolver.DEFAULT_ACCENT in svg
    # the inline icon is the only image the policy lets in
    policy = rv.headers["Content-Security-Policy"]
    assert "img-src data:;" in policy and "default-src 'none'" in policy


async def test_resolver_ui_favicon_uses_accent():
    _, page = await ui_page(accent="#aa3300")
    icon = page.split('rel="icon" type="image/svg+xml" href="')[1].split('"')[0]
    assert "#aa3300" in unquote(icon)


def test_policy_without_images():
    assert "img-src" not in resolver.ui_content_security_policy("<p></p>")
