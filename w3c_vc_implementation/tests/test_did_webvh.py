import asyncio
from tempfile import TemporaryDirectory

import pytest
from acapy_agent.utils.testing import create_test_profile
from did_webvh.const import HISTORY_FILENAME
from did_webvh.history import did_base_url, update_document_state
from did_webvh.provision import auto_provision_did

from w3c_vc_implementation.common.config import Config
from w3c_vc_implementation.specs.did_resolution.v1_0.methods import webvh, webvh_cache
from w3c_vc_implementation.specs.did_resolution.v1_0.methods.webvh_cache import (
    FetchCache,
    FetchError,
)
from w3c_vc_implementation.specs.did_resolution.v1_0.models import ResolutionOptions
from w3c_vc_implementation.specs.did_resolution.v1_0.resolver import resolve

ERROR = "https://www.w3.org/ns/did#"


class FakeWeb:
    """Serves files by URL and counts fetches."""

    def __init__(self, files=None):
        self.files = dict(files or {})
        self.fetches = []

    async def fetch(self, url, max_bytes):
        self.fetches.append(url)
        await asyncio.sleep(0)
        if url not in self.files:
            raise FetchError(f"HTTP 404 fetching {url}", 404)
        text = self.files[url]
        if len(text.encode()) > max_bytes:
            raise FetchError(f"{url} is larger than {max_bytes} bytes")
        return text


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
async def log():
    """A did:webvh 1.0 DID with two versions: (did, log text, states)."""
    with TemporaryDirectory("w3c-vc-implementation-webvh") as tempdir:
        doc_dir, state, key = await auto_provision_did(
            "domain.example", "ed25519", "passkey", target_dir=tempdir
        )
        first = state
        second = update_document_state(first, key, params_update={"ttl": 300})
        lines = [first.history_json(), second.history_json()]
        yield first.document_id, "\n".join(lines) + "\n", (first, second, key)
        del doc_dir


@pytest.fixture
async def profile():
    return await create_test_profile()


@pytest.fixture
def web(monkeypatch):
    fake = FakeWeb()
    monkeypatch.setattr(webvh_cache, "fetch_text", fake.fetch)
    original_init = FetchCache.__init__

    def init(self, profile, config=None, fetcher=None, clock=webvh_cache._now):
        original_init(self, profile, config, fetcher or fake.fetch, clock)

    monkeypatch.setattr(FetchCache, "__init__", init)
    return fake


def log_url(did):
    return did_base_url(did) + HISTORY_FILENAME


async def test_resolve_did_webvh(log, profile, web):
    did, text, (first, second, _) = log
    web.files[log_url(did)] = text
    result = await resolve(did, ResolutionOptions(), profile=profile)
    body = result.to_json()
    assert result.error is None
    assert body["didDocument"]["id"] == did
    services = [s["id"] for s in body["didDocument"]["service"]]
    assert f"{did}#files" in services and f"{did}#whois" in services
    metadata = body["didDocumentMetadata"]
    assert metadata["versionId"] == second.version_id
    assert metadata["versionNumber"] == 2
    assert metadata["deactivated"] is False
    for name in ("created", "updated", "versionTime"):
        assert metadata[name].endswith("Z") and "." not in metadata[name]
    assert "watchers" not in metadata


async def test_resolve_version_options(log, profile, web):
    did, text, (first, second, _) = log
    web.files[log_url(did)] = text
    for options in (
        {"versionNumber": "1"},
        {"versionId": first.version_id},
    ):
        result = await resolve(
            did, ResolutionOptions.model_validate(options), profile=profile
        )
        assert result.did_document_metadata.version_id == first.version_id
    # every resolution above used the one cached fetch
    assert web.fetches == [log_url(did)]


@pytest.mark.parametrize(
    "options, error",
    [
        ({"versionNumber": "0"}, "INVALID_OPTIONS"),
        ({"versionNumber": "x"}, "INVALID_OPTIONS"),
        ({"versionNumber": "9"}, "NOT_FOUND"),
        ({"noCache": "true"}, "FEATURE_NOT_SUPPORTED"),
        ({"noCache": "maybe"}, "INVALID_OPTIONS"),
        ({"service": "files"}, "FEATURE_NOT_SUPPORTED"),
    ],
)
async def test_resolve_option_errors(log, profile, web, options, error):
    did, text, _ = log
    web.files[log_url(did)] = text
    result = await resolve(
        did, ResolutionOptions.model_validate(options), profile=profile
    )
    assert result.error.type == ERROR + error


async def test_no_cache_false_is_accepted(log, profile, web):
    did, text, _ = log
    web.files[log_url(did)] = text
    options = ResolutionOptions.model_validate({"noCache": "false"})
    assert (await resolve(did, options, profile=profile)).error is None


async def test_not_found(profile, web):
    did = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:missing.example"
    result = await resolve(did, ResolutionOptions(), profile=profile)
    assert result.error.type == ERROR + "NOT_FOUND"


async def test_log_for_another_did_is_invalid(log, profile, web):
    did, text, _ = log
    other = did.replace("domain.example", "other.example")
    web.files[log_url(other)] = text
    result = await resolve(other, ResolutionOptions(), profile=profile)
    assert result.error.type == ERROR + "INVALID_DID"


async def test_tampered_log_is_invalid(log, profile, web):
    did, text, _ = log
    web.files[log_url(did)] = text.replace('"ttl": 300', '"ttl": 301')
    result = await resolve(did, ResolutionOptions(), profile=profile)
    assert result.error.type == ERROR + "INVALID_DID"


async def test_old_method_version_is_invalid(log, profile, web):
    did, text, _ = log
    web.files[log_url(did)] = text.replace("did:webvh:1.0", "did:webvh:0.5")
    result = await resolve(did, ResolutionOptions(), profile=profile)
    assert result.error.type == ERROR + "INVALID_DID"


async def test_deactivated(log, profile, web):
    did, text, (first, second, key) = log
    third = update_document_state(second, key, params_update={"deactivated": True})
    web.files[log_url(did)] = text + third.history_json() + "\n"
    result = await resolve(did, ResolutionOptions(), profile=profile)
    assert result.error is None
    assert result.did_document is None
    assert result.did_document_metadata.deactivated is True


# The cache


def cache_for(profile, web, clock, **settings):
    config = Config(host="", port=0, **settings)
    return FetchCache(profile, config, fetcher=web.fetch, clock=clock)


async def test_cache_hit_then_refetch_after_expiry(profile):
    web, clock = FakeWeb({"https://a.example/f": "one"}), Clock()
    cache = cache_for(profile, web, clock, cache_max_ttl=100)
    assert await cache.get("https://a.example/f") == "one"
    web.files["https://a.example/f"] = "two"
    clock.now += 99
    assert await cache.get("https://a.example/f") == "one"
    clock.now += 2
    assert await cache.get("https://a.example/f") == "two"
    assert len(web.fetches) == 2


async def test_cache_survives_a_new_cache_object(profile):
    web, clock = FakeWeb({"https://a.example/f": "one"}), Clock()
    await cache_for(profile, web, clock).get("https://a.example/f")
    await cache_for(profile, web, clock).get("https://a.example/f")
    assert len(web.fetches) == 1


async def test_cache_keeps_failures_for_negative_ttl(profile):
    web, clock = FakeWeb(), Clock()
    cache = cache_for(profile, web, clock, cache_negative_ttl=60)
    for _ in range(3):
        with pytest.raises(FetchError):
            await cache.get("https://a.example/missing")
    assert len(web.fetches) == 1
    web.files["https://a.example/missing"] = "found"
    clock.now += 61
    assert await cache.get("https://a.example/missing") == "found"
    assert len(web.fetches) == 2


async def test_set_ttl_shortens_but_never_extends(profile):
    web, clock = FakeWeb({"https://a.example/f": "one"}), Clock()
    cache = cache_for(profile, web, clock, cache_max_ttl=100)
    await cache.get("https://a.example/f")
    await cache.set_ttl("https://a.example/f", 10)
    clock.now += 11
    await cache.get("https://a.example/f")
    assert len(web.fetches) == 2
    await cache.set_ttl("https://a.example/f", 10_000)  # capped at 100
    clock.now += 101
    await cache.get("https://a.example/f")
    assert len(web.fetches) == 3


async def test_concurrent_requests_share_one_fetch(profile):
    web, clock = FakeWeb({"https://a.example/f": "one"}), Clock()
    cache = cache_for(profile, web, clock)
    texts = await asyncio.gather(*(cache.get("https://a.example/f") for _ in range(5)))
    assert texts == ["one"] * 5
    assert len(web.fetches) == 1


async def test_cache_max_entries(profile):
    urls = [f"https://a.example/{n}" for n in range(4)]
    web, clock = FakeWeb({u: u for u in urls}), Clock()
    cache = cache_for(profile, web, clock, cache_max_entries=2)
    for url in urls:
        clock.now += 1
        await cache.get(url)
    # the two most recent are kept, the oldest are fetched again
    await cache.get(urls[3])
    await cache.get(urls[2])
    assert len(web.fetches) == 4
    await cache.get(urls[0])
    assert len(web.fetches) == 5


async def test_file_size_limit(profile):
    web, clock = FakeWeb({"https://a.example/big": "x" * 11}), Clock()
    cache = cache_for(profile, web, clock, max_fetch_bytes=10)
    with pytest.raises(FetchError):
        await cache.get("https://a.example/big")


async def test_without_profile_nothing_is_stored():
    web, clock = FakeWeb({"https://a.example/f": "one"}), Clock()
    cache = cache_for(None, web, clock)
    await cache.get("https://a.example/f")
    await cache.get("https://a.example/f")
    assert len(web.fetches) == 2


def test_datetime_value_drops_subseconds():
    assert webvh.datetime_value("2024-01-02T03:04:05.678Z") == "2024-01-02T03:04:05Z"
    assert webvh.datetime_value("2024-01-02T05:04:05+02:00") == "2024-01-02T03:04:05Z"
