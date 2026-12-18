import asyncio
import json

import pytest
from acapy_agent.utils.testing import create_test_profile

from w3c_vc_implementation.specs.did_resolution.v1_0.methods import (
    MethodError,
    web,
    webvh_cache,
)
from w3c_vc_implementation.specs.did_resolution.v1_0.methods.webvh_cache import (
    FetchCache,
    FetchError,
)
from w3c_vc_implementation.specs.did_resolution.v1_0.models import ResolutionOptions
from w3c_vc_implementation.specs.did_resolution.v1_0.resolver import resolve

DID = "did:web:example.com"
URL = "https://example.com/.well-known/did.json"
PATH_DID = "did:web:example.com:user:alice"
PATH_URL = "https://example.com/user/alice/did.json"


def document(did):
    return {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-1",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            }
        ],
    }


class FakeWeb:
    """Serves files by URL and counts fetches."""

    def __init__(self):
        self.files = {}
        self.fetches = []

    async def fetch(self, url, max_bytes):
        self.fetches.append(url)
        await asyncio.sleep(0)
        if url not in self.files:
            raise FetchError(f"HTTP 404 fetching {url}", 404)
        return self.files[url]


@pytest.fixture
async def profile():
    return await create_test_profile()


@pytest.fixture
def fake_web(monkeypatch):
    fake = FakeWeb()
    monkeypatch.setattr(webvh_cache, "fetch_text", fake.fetch)
    original_init = FetchCache.__init__

    def init(self, profile, config=None, fetcher=None, clock=webvh_cache._now):
        original_init(self, profile, config, fetcher or fake.fetch, clock)

    monkeypatch.setattr(FetchCache, "__init__", init)
    return fake


@pytest.mark.parametrize(
    "did, url",
    [
        (DID, URL),
        (PATH_DID, PATH_URL),
        ("did:web:w3c-ccg.github.io", "https://w3c-ccg.github.io/.well-known/did.json"),
        (
            "did:web:w3c-ccg.github.io:user:alice",
            "https://w3c-ccg.github.io/user/alice/did.json",
        ),
        ("did:web:example.com%3A3000", "https://example.com:3000/.well-known/did.json"),
        (
            "did:web:example.com%3A3000:user:alice",
            "https://example.com:3000/user/alice/did.json",
        ),
        ("did:web:example.com%3a8443:a", "https://example.com:8443/a/did.json"),
        ("did:web:example.com:a%20b", "https://example.com/a%20b/did.json"),
    ],
)
def test_document_url(did, url):
    assert web.document_url(did) == url


@pytest.mark.parametrize(
    "did",
    [
        "did:web:127.0.0.1",
        "did:web:127.1",
        "did:web:example.com%3A",
        "did:web:example.com%3A0",
        "did:web:example.com%3A70000",
        "did:web:example.com%3Aabc",
        "did:web:example.com%3A80%3A81",
        "did:web:-example.com",
        "did:web:example..com",
        "did:web:exa_mple.com",
        "did:web:example%2Ecom",
        "did:web:example.com::alice",
        "did:web:example.com:..:alice",
        "did:web:example.com:.",
    ],
)
async def test_invalid_did(did, fake_web):
    with pytest.raises(MethodError) as raised:
        web.document_url(did)
    assert raised.value.name == "INVALID_DID"
    result = await resolve(did, ResolutionOptions())
    assert result.error.name == "INVALID_DID"
    assert fake_web.fetches == []


@pytest.mark.parametrize("did, url", [(DID, URL), (PATH_DID, PATH_URL)])
async def test_resolve(did, url, profile, fake_web):
    fake_web.files[url] = json.dumps(document(did))
    result = await resolve(did, ResolutionOptions(), profile=profile)
    assert result.error is None
    assert result.did_document == document(did)
    assert result.did_resolution_metadata.content_type == "application/did"
    assert result.to_json()["didDocumentMetadata"] == {}
    # a second resolution reuses the cached fetch
    await resolve(did, ResolutionOptions(), profile=profile)
    assert fake_web.fetches == [url]


async def test_not_found(profile, fake_web):
    result = await resolve(DID, ResolutionOptions(), profile=profile)
    assert result.error.name == "NOT_FOUND"
    assert fake_web.fetches == [URL]


async def test_network_error_is_not_found(profile, fake_web):
    async def unreachable(url, max_bytes):
        raise FetchError(f"error fetching {url}: connection refused")

    fake_web.fetch = unreachable
    result = await resolve(DID, ResolutionOptions(), profile=profile)
    assert result.error.name == "NOT_FOUND"


async def test_id_mismatch_is_invalid_document(profile, fake_web):
    fake_web.files[URL] = json.dumps(document("did:web:other.example"))
    result = await resolve(DID, ResolutionOptions(), profile=profile)
    assert result.error.name == "INVALID_DID_DOCUMENT"
    assert result.did_document is None


async def test_missing_id_is_invalid_document(profile, fake_web):
    body = document(DID)
    del body["id"]
    fake_web.files[URL] = json.dumps(body)
    result = await resolve(DID, ResolutionOptions(), profile=profile)
    assert result.error.name == "INVALID_DID_DOCUMENT"


@pytest.mark.parametrize("text", ["<html></html>", "[]", '"did"', ""])
async def test_not_a_json_object_is_invalid_document(text, profile, fake_web):
    fake_web.files[URL] = text
    result = await resolve(DID, ResolutionOptions(), profile=profile)
    assert result.error.name == "INVALID_DID_DOCUMENT"


@pytest.mark.parametrize(
    "options",
    [
        {"versionId": "1"},
        {"versionTime": "2024-01-01T00:00:00Z"},
        {"noCache": "true"},
    ],
)
async def test_only_accept_is_supported(options, profile, fake_web):
    fake_web.files[URL] = json.dumps(document(DID))
    result = await resolve(
        DID, ResolutionOptions.model_validate(options), profile=profile
    )
    assert result.error.name == "FEATURE_NOT_SUPPORTED"
    assert fake_web.fetches == []


async def test_accept(profile, fake_web):
    fake_web.files[URL] = json.dumps(document(DID))
    options = ResolutionOptions(accept="application/did+ld+json")
    result = await resolve(DID, options, profile=profile)
    assert result.did_resolution_metadata.content_type == "application/did+ld+json"
