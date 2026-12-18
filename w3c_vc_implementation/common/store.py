"""Records and keys kept by the services, in ACA-Py's Askar store.

With an Askar profile, records are Askar entries (category, name, JSON
value, tags) and keys are Askar keys. Without one (unit tests, or a
non-Askar wallet), the same interface keeps them in memory for the life of
the process.

For VCALM this is the storage service (VCALM v1.0, 2.2 Services: "A storage
service is used by each actor in the system to store their own verifiable
credentials and corresponding data, as needed."). VCALM defines no endpoints
for it.
https://www.w3.org/TR/vcalm/#dfn-storage-service
"""

import json
from dataclasses import dataclass, field

from aries_askar import Key, KeyAlg

CATEGORY_PREFIX = "w3c_vc_implementation."


@dataclass
class MemoryBackend:
    """Records and keys in process memory."""

    records: dict = field(default_factory=dict)
    keys: dict = field(default_factory=dict)


class Store:
    """Records by category and name, plus named keys."""

    def __init__(self, profile=None, memory: MemoryBackend | None = None):
        """Use the profile's Askar store, or process memory without one."""
        self.profile = profile
        self.memory = memory if memory is not None else MemoryBackend()

    def _askar(self) -> bool:
        return self.profile is not None and getattr(
            self.profile, "backend", ""
        ).lower().startswith("askar")

    # Records

    async def get(self, category: str, name: str) -> dict | None:
        """A record value, or None."""
        if not self._askar():
            value = self.memory.records.get((category, name))
            return json.loads(value) if value is not None else None
        async with self.profile.session() as session:
            entry = await session.handle.fetch(CATEGORY_PREFIX + category, name)
            return entry.value_json if entry else None

    async def put(
        self, category: str, name: str, value: dict, tags: dict | None = None
    ) -> None:
        """Insert or replace a record."""
        if not self._askar():
            self.memory.records[(category, name)] = json.dumps(value)
            self.memory.records[("tags", category, name)] = dict(tags or {})
            return
        async with self.profile.session() as session:
            handle = session.handle
            if await handle.fetch(CATEGORY_PREFIX + category, name):
                await handle.replace(
                    CATEGORY_PREFIX + category, name, value_json=value, tags=tags
                )
            else:
                await handle.insert(
                    CATEGORY_PREFIX + category, name, value_json=value, tags=tags
                )

    async def insert(
        self, category: str, name: str, value: dict, tags: dict | None = None
    ) -> bool:
        """Insert a record if no record has the name; False if one does."""
        if not self._askar():
            if (category, name) in self.memory.records:
                return False
            await self.put(category, name, value, tags)
            return True
        async with self.profile.transaction() as txn:
            handle = txn.handle
            if await handle.fetch(CATEGORY_PREFIX + category, name, for_update=True):
                return False
            await handle.insert(
                CATEGORY_PREFIX + category, name, value_json=value, tags=tags
            )
            await txn.commit()
            return True

    async def delete(self, category: str, name: str) -> bool:
        """Remove a record; False if there was none."""
        if not self._askar():
            self.memory.records.pop(("tags", category, name), None)
            return self.memory.records.pop((category, name), None) is not None
        async with self.profile.session() as session:
            handle = session.handle
            if not await handle.fetch(CATEGORY_PREFIX + category, name):
                return False
            await handle.remove(CATEGORY_PREFIX + category, name)
            return True

    async def find(self, category: str, tags: dict | None = None) -> list[dict]:
        """Values of the records in a category whose tags match."""
        tags = tags or {}
        if not self._askar():
            found = []
            for key, value in self.memory.records.items():
                if len(key) == 2 and key[0] == category:
                    record_tags = self.memory.records.get(("tags", category, key[1]), {})
                    if all(record_tags.get(k) == v for k, v in tags.items()):
                        found.append(json.loads(value))
            return found
        async with self.profile.session() as session:
            entries = await session.handle.fetch_all(
                CATEGORY_PREFIX + category, tags or None
            )
            # Askar 0.5's EntryList iterator has no __iter__: read by index
            return [entries[index].value_json for index in range(len(entries))]

    # Keys

    async def ed25519_key(self, name: str) -> Key:
        """The named Ed25519 key, generated on first use."""
        return await self.key(name, KeyAlg.ED25519)

    async def key(self, name: str, algorithm: KeyAlg) -> Key:
        """The named key, generated with ``algorithm`` on first use.

        A stored key with another algorithm is an error, not replaced.
        """
        if not self._askar():
            key = self.memory.keys.get(name)
            if key is None:
                key = self.memory.keys[name] = Key.generate(algorithm)
            return _checked(key, name, algorithm)
        async with self.profile.transaction() as txn:
            entry = await txn.handle.fetch_key(CATEGORY_PREFIX + name, for_update=True)
            if entry is not None:
                return _checked(entry.key, name, algorithm)
            key = Key.generate(algorithm)
            await txn.handle.insert_key(CATEGORY_PREFIX + name, key)
            await txn.commit()
            return key


def _checked(key: Key, name: str, algorithm: KeyAlg) -> Key:
    if key.algorithm != algorithm:
        raise ValueError(f"key {name!r} is {key.algorithm.value}, not {algorithm.value}")
    return key
