import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from w3c_vc_implementation.common.config import Config
from w3c_vc_implementation.specs.did_resolution.v1_0 import routes
from w3c_vc_implementation.specs.did_resolution.v1_0.models import ResolutionOptions
from w3c_vc_implementation.specs.did_resolution.v1_0.resolver import parse_accept, resolve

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
    from w3c_vc_implementation.specs.did_resolution.v1_0.methods import key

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


def test_config_from_plugin_config(monkeypatch):
    for env in (
        "ACAPY_W3C_VCALM_HOST",
        "ACAPY_W3C_VCALM_PORT",
        "ACAPY_W3C_VCALM_TLS_CERT",
        "ACAPY_W3C_VCALM_TLS_KEY",
        "ACAPY_W3C_VCALM_PUBLIC_URL",
    ):
        monkeypatch.delenv(env, raising=False)
    server = {"host": "127.0.0.1", "port": 8443, "public_url": "https://vc.example/"}
    config = Config.from_settings(
        {"plugin_config": {"w3c-vc-implementation": {"vcalm": server}}}
    )
    assert config == Config(host="127.0.0.1", port=8443, public_url="https://vc.example/")
    assert config.public_url == "https://vc.example"
    assert not config.tls


def test_config_reads_server_settings_only_from_vcalm(monkeypatch):
    for env in ("ACAPY_W3C_VCALM_HOST", "ACAPY_W3C_VCALM_PORT"):
        monkeypatch.delenv(env, raising=False)
    # The server settings are not read from the top of the section, and
    # the acapy_w3c section and ACAPY_W3C_PORT are gone
    monkeypatch.setenv("ACAPY_W3C_PORT", "9000")
    config = Config.from_settings(
        {
            "plugin_config": {
                "w3c-vc-implementation": {"host": "127.0.0.1", "port": 8443},
                "acapy_w3c": {"vcalm": {"port": 8444}},
            }
        }
    )
    assert (config.host, config.port) == ("0.0.0.0", 8080)


def test_config_env_fallback_and_tls(monkeypatch):
    monkeypatch.setenv("ACAPY_W3C_VCALM_PORT", "9000")
    monkeypatch.setenv("ACAPY_W3C_VCALM_TLS_CERT", "cert.pem")
    monkeypatch.setenv("ACAPY_W3C_VCALM_TLS_KEY", "key.pem")
    config = Config.from_settings({})
    assert (config.host, config.port, config.tls) == ("0.0.0.0", 9000, True)


def test_config_needs_both_tls_files(monkeypatch):
    monkeypatch.delenv("ACAPY_W3C_VCALM_TLS_KEY", raising=False)
    monkeypatch.setenv("ACAPY_W3C_VCALM_TLS_CERT", "cert.pem")
    with pytest.raises(ValueError):
        Config.from_settings({})
