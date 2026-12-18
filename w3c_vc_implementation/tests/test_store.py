"""The record store on an Askar profile."""

from acapy_agent.utils.testing import create_test_profile

from w3c_vc_implementation.common.store import Store


async def test_find_on_askar():
    profile = await create_test_profile()
    store = Store(profile, None)
    assert store._askar()
    await store.put("thing", "a", {"id": "a"}, {"group": "1"})
    await store.put("thing", "b", {"id": "b"}, {"group": "2"})
    await store.put("thing", "c", {"id": "c"}, {"group": "1"})
    found = await store.find("thing", {"group": "1"})
    assert sorted(record["id"] for record in found) == ["a", "c"]
    assert len(await store.find("thing")) == 3
    assert await store.find("nothing") == []
