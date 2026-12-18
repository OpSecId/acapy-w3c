"""The index: the agent's records as the console lists them.

VCALM leaves it to a coordinator to keep track of what it coordinates
(VCALM v1.0, 2.2 Services). The console copies the summaries the agent's
admin list endpoints give (``/w3c/vcalm/*``) into its SQLite file:

- a full sync at startup and every ``CONSOLE_SYNC_SECONDS``;
- one kind (or one workflow's exchanges) after the console changes it, or
  when a callback names an exchange.

Each sync makes the index of what it read exactly what the agent listed,
so records the agent no longer has are dropped.
"""

import asyncio
import logging
from urllib.parse import quote

from .agent import Agent, AgentError
from .storage import Storage

LOGGER = logging.getLogger(__name__)

PREFIX = "/w3c/vcalm"
WORKFLOWS = "workflow"
EXCHANGES = "exchange"
CREDENTIALS = "credential"
STATUS_LISTS = "status-list"
IDENTIFIERS = "identifier"
# kind: admin list path
KINDS = {
    WORKFLOWS: "/workflows",
    CREDENTIALS: "/credentials",
    STATUS_LISTS: "/status-lists",
    IDENTIFIERS: "/identifiers",
}


def record_id(kind: str, summary: dict) -> str:
    """The index id of a summary: status lists are named within their instance."""
    if kind == STATUS_LISTS:
        return f"{summary['statusId']}/{summary['id']}"
    if kind == IDENTIFIERS:
        return f"{summary['role']}/{summary['instance']}"
    return str(summary["id"])


class Index:
    """The agent's records, kept in the console's storage."""

    def __init__(self, agent: Agent, storage: Storage):
        """Index the agent's records into the storage."""
        self.agent = agent
        self.storage = storage

    @property
    def tenant(self) -> str:
        """The wallet the index holds."""
        return self.agent.tenant

    async def sync_kind(self, kind: str) -> None:
        """Read one kind again (workflows also read their exchanges)."""
        summaries = await self.agent.admin_list(PREFIX + KINDS[kind])
        self.storage.replace_records(
            self.tenant,
            kind,
            [
                {
                    "id": record_id(kind, summary),
                    "url": summary.get("url"),
                    "summary": summary,
                }
                for summary in summaries
            ],
        )
        if kind == WORKFLOWS:
            ids = {str(summary["id"]) for summary in summaries}
            for workflow_id in sorted(ids):
                await self.sync_exchanges(workflow_id)
            self.storage.drop_parents_except(self.tenant, EXCHANGES, ids)

    async def sync_exchanges(self, workflow_id: str) -> None:
        """Read one workflow's exchanges again."""
        try:
            summaries = await self.agent.admin_list(
                f"{PREFIX}/workflows/{quote(workflow_id, safe='')}/exchanges"
            )
        except AgentError as error:
            LOGGER.warning("exchanges of %s: %s", workflow_id, error)
            summaries = []
        self.storage.replace_records(
            self.tenant,
            EXCHANGES,
            [{"id": str(s["id"]), "url": s.get("url"), "summary": s} for s in summaries],
            parent=workflow_id,
        )

    async def sync(self) -> None:
        """A full sync of every kind."""
        for kind in KINDS:
            await self.sync_kind(kind)

    async def refresh(self, kind: str, workflow_id: str | None = None) -> None:
        """Read one kind again, logging instead of raising."""
        try:
            if kind == EXCHANGES and workflow_id is not None:
                await self.sync_exchanges(workflow_id)
            else:
                await self.sync_kind(kind)
        except AgentError as error:
            LOGGER.warning("index refresh of %s failed: %s", kind, error)

    async def run(self, seconds: float) -> None:
        """Sync now, then every ``seconds``, until cancelled."""
        while True:
            try:
                await self.sync()
            except AgentError as error:
                LOGGER.warning("index sync failed: %s", error)
            except Exception:  # noqa: BLE001 - keep the loop alive, log the cause
                LOGGER.exception("index sync failed")
            await asyncio.sleep(seconds)
