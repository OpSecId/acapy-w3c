from urllib.parse import unquote

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from acapy_w3c.common.config import Config
from acapy_w3c.common.server import CONFIG_KEY
from acapy_w3c.specs.did_resolution.v1_0 import routes
from acapy_w3c.specs.did_resolution.v1_0.models import ResolutionOptions
from acapy_w3c.specs.did_resolution.v1_0.resolver import parse_accept, resolve

P256 = "did:key:zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv"
ERROR = "https://www.w3.org/ns/did#"
RESULT = "application/did-resolution"


@pytest.fixture
async def client():
    app = web.Application()
    routes.register(app)
    async with TestClient(TestServer(app)) as client:
        yield client


async def get(client, did, accept=RESULT, **query):
    rv = await client.get(
        f"/1.0/identifiers/{did}", params=query, headers={"Accept": accept}
    )
    return rv, await rv.json(content_type=None)


async def test_resolve_success():
    result = await resolve(P256, ResolutionOptions())
    body = result.to_json()
    assert body["didDocument"]["id"] == P256
    assert body["didResolutionMetadata"] == {"contentType": "application/did"}
    assert body["didDocumentMetadata"] == {}


@pytest.mark.parametrize(
    "did, options, error",
    [
        ("not-a-did", {}, "INVALID_DID"),
        ("did:example", {}, "INVALID_DID"),
        ("did:unsupported:123", {}, "METHOD_NOT_SUPPORTED"),
        (P256, {"versionId": "1"}, "FEATURE_NOT_SUPPORTED"),
        (P256, {"service": "files"}, "FEATURE_NOT_SUPPORTED"),
        (P256, {"versionTime": "not-a-datetime"}, "INVALID_OPTIONS"),
        (P256, {"versionTime": "2020-12-20T19:17:47.5Z"}, "INVALID_OPTIONS"),
        (P256, {"accept": "text/html"}, "REPRESENTATION_NOT_SUPPORTED"),
    ],
)
async def test_resolve_errors(did, options, error):
    result = await resolve(did, ResolutionOptions.model_validate(options))
    assert result.to_json() == {
        "didDocument": None,
        "didResolutionMetadata": {"error": result.error.model_dump(exclude_none=True)},
        "didDocumentMetadata": {},
    }
    assert result.error.type == ERROR + error


async def test_resolve_valid_version_time():
    options = ResolutionOptions(version_time="2020-12-20T19:17:47Z")
    assert (await resolve(P256, options)).error is None


async def test_resolve_unexpected_error_is_internal_error(monkeypatch):
    from acapy_w3c.specs.did_resolution.v1_0.methods import key

    async def broken(did, options):
        raise RuntimeError("boom")

    monkeypatch.setattr(key, "resolve", broken)
    result = await resolve(P256, ResolutionOptions())
    assert result.error.type == ERROR + "INTERNAL_ERROR"


def test_parse_accept_orders_by_q():
    assert parse_accept("application/did;q=0.5, application/did-resolution") == [
        "application/did-resolution",
        "application/did",
    ]
    assert parse_accept("text/html;q=0") == []


async def test_http_resolution_result(client):
    rv, body = await get(client, P256)
    assert rv.status == 200
    assert rv.headers["Content-Type"] == RESULT
    assert body["didDocument"]["id"] == P256


async def test_http_url_encoded_did(client):
    rv, body = await get(
        client, P256.replace(":", "%3A"), versionTime="2020-12-20T19:17:47Z"
    )
    assert rv.status == 200
    assert body["didDocument"]["id"] == P256


async def test_http_no_accept_header_returns_result(client):
    rv = await client.get(f"/1.0/identifiers/{P256}", skip_auto_headers=["Accept"])
    assert rv.status == 200
    assert rv.headers["Content-Type"] == RESULT


@pytest.mark.parametrize("accept", ["application/did", "application/did+ld+json"])
async def test_http_did_document_only(client, accept):
    rv, body = await get(client, P256, accept=accept)
    assert rv.status == 200
    assert rv.headers["Content-Type"] == accept
    assert body["id"] == P256
    assert "didResolutionMetadata" not in body


@pytest.mark.parametrize(
    "did, accept, query, status",
    [
        ("not-a-did", RESULT, {}, 400),
        ("did:example", RESULT, {}, 400),
        ("did:key:abc/path", RESULT, {}, 400),
        ("did:unsupported:123", RESULT, {}, 501),
        (P256, RESULT, {"versionTime": "nope"}, 400),
        (P256, RESULT, {"versionId": "1"}, 501),
        (P256, "text/html", {}, 406),
    ],
)
async def test_http_error_status(client, did, accept, query, status):
    rv, body = await get(client, did, accept=accept, **query)
    assert rv.status == status
    assert rv.headers["Content-Type"] == RESULT
    assert body["didDocument"] is None
    assert body["didDocumentMetadata"] == {}
    assert body["didResolutionMetadata"]["error"]["type"].startswith(ERROR)


async def test_http_resolver_ui(client):
    rv = await client.get("/")
    assert rv.status == 200
    assert rv.headers["Content-Type"] == "text/html; charset=utf-8"
    policy = rv.headers["Content-Security-Policy"]
    assert "script-src 'sha256-" in policy and "unsafe-inline" not in policy
    page = await rv.text()
    assert "/1.0/identifiers/" in page
    assert "#did-resolution-metadata" in page and "#did-document-metadata" in page


@pytest.mark.parametrize(
    "path, query",
    [
        (P256, {}),
        (P256.replace(":", "%3A"), {}),
        (P256, {"versionTime": "2020-12-20T19:17:47Z"}),
        ("did:example", {}),
        ("did:unsupported:123", {}),
        (P256, {"versionTime": "nope"}),
    ],
)
async def test_http_shortcut_matches_identifiers(client, path, query):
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
async def test_http_shortcut_needs_did_resolution_accept(client, headers):
    rv = await client.get(f"/{P256}", headers=headers)
    assert rv.status == 404


async def test_http_shortcut_no_accept_header(client):
    rv = await client.get(f"/{P256}", skip_auto_headers=["Accept"])
    assert rv.status == 404


async def test_http_shortcut_only_for_dids(client):
    rv = await client.get("/not-a-did", headers={"Accept": RESULT})
    assert rv.status == 404


def csp_hashes_match(page, policy):
    # the policy is computed from the page as served, brand values included
    assert policy == routes.ui_content_security_policy(page, data_images=True)
    # every inline script (the early theme script and the app) has a hash
    scripts = page.count("<script>")
    script_src = policy.split("script-src ")[1].split(";")[0]
    assert scripts == 2
    assert script_src.count("'sha256-") == scripts


async def ui_page(config):
    app = web.Application()
    app[CONFIG_KEY] = config
    routes.register(app)
    async with TestClient(TestServer(app)) as client:
        rv = await client.get("/")
        return rv, await rv.text()


async def test_http_resolver_ui_default_brand(client):
    rv = await client.get("/")
    page = await rv.text()
    assert "<title>DID Resolver</title>" in page
    assert "<h1>DID Resolver</h1>" in page
    # the logo and title link back to the landing page, without a DID query
    assert '<a class="home" href="./"' in page
    assert "{{" not in page and "/*{{brand}}*/" not in page
    csp_hashes_match(page, rv.headers["Content-Security-Policy"])


async def test_http_resolver_ui_custom_brand():
    rv, page = await ui_page(
        Config(
            host="",
            port=0,
            ui_title="DID Observer",
            ui_tagline="Watch DIDs",
            ui_accent="#ffcc00",
        )
    )
    assert "<title>DID Observer</title>" in page and "<h1>DID Observer</h1>" in page
    assert "<p>Watch DIDs, following" in page
    # the brand color, lightened in dark mode
    assert (
        ":root { --accent: light-dark(#ffcc00, color-mix(in srgb, #ffcc00 65%, white)); }"
        in page
    )
    csp_hashes_match(page, rv.headers["Content-Security-Policy"])


async def test_http_resolver_ui_escapes_brand():
    _, page = await ui_page(
        Config(host="", port=0, ui_title='<script>alert("x")</script>')
    )
    assert "<script>alert" not in page
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page


def test_config_ui_accent_validation(monkeypatch, caplog):
    monkeypatch.setenv("ACAPY_W3C_UI_ACCENT", "red; background: url(x)")
    assert Config.from_settings({}).ui_accent is None
    assert "not a #rrggbb color" in caplog.text
    monkeypatch.setenv("ACAPY_W3C_UI_ACCENT", "#0E8FA3")
    assert Config.from_settings({}).ui_accent == "#0e8fa3"


def test_config_from_plugin_config(monkeypatch):
    for env in (
        "ACAPY_W3C_HOST",
        "ACAPY_W3C_PORT",
        "ACAPY_W3C_TLS_CERT",
        "ACAPY_W3C_TLS_KEY",
        "ACAPY_W3C_UI_TITLE",
        "ACAPY_W3C_UI_TAGLINE",
        "ACAPY_W3C_UI_ACCENT",
    ):
        monkeypatch.delenv(env, raising=False)
    config = Config.from_settings(
        {"plugin_config": {"acapy_w3c": {"host": "127.0.0.1", "port": 8443}}}
    )
    assert config == Config(host="127.0.0.1", port=8443)
    assert not config.tls


def test_config_env_fallback_and_tls(monkeypatch):
    monkeypatch.setenv("ACAPY_W3C_PORT", "9000")
    monkeypatch.setenv("ACAPY_W3C_TLS_CERT", "cert.pem")
    monkeypatch.setenv("ACAPY_W3C_TLS_KEY", "key.pem")
    config = Config.from_settings({})
    assert (config.host, config.port, config.tls) == ("0.0.0.0", 9000, True)


def test_config_needs_both_tls_files(monkeypatch):
    monkeypatch.delenv("ACAPY_W3C_TLS_KEY", raising=False)
    monkeypatch.setenv("ACAPY_W3C_TLS_CERT", "cert.pem")
    with pytest.raises(ValueError):
        Config.from_settings({})


async def test_http_resolver_ui_favicon(client):
    rv = await client.get("/")
    page = await rv.text()
    icon = page.split('<link rel="icon" type="image/svg+xml" href="')[1].split('"')[0]
    assert icon.startswith("data:image/svg+xml,")
    svg = unquote(icon.split(",", 1)[1])
    assert svg.startswith("<svg") and routes.DEFAULT_ACCENT in svg
    # the inline icon is the only image the policy lets in
    policy = rv.headers["Content-Security-Policy"]
    assert "img-src data:;" in policy and "default-src 'none'" in policy


async def test_http_resolver_ui_favicon_uses_accent():
    _, page = await ui_page(Config(host="", port=0, ui_accent="#aa3300"))
    icon = page.split('rel="icon" type="image/svg+xml" href="')[1].split('"')[0]
    assert "#aa3300" in unquote(icon)


def test_other_pages_keep_images_blocked():
    assert "img-src" not in routes.ui_content_security_policy("<p></p>")
