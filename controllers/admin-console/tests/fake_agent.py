"""A fake w3c-vc-implementation agent: token, VCALM, admin list and multitenancy endpoints."""

import base64
import hashlib
import json
import re
import time
from urllib.parse import quote, urlsplit

import base58
from aiohttp import web
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CLIENT = ("console", "client-secret")
API_KEY = "admin-key"
ALLOCATOR = "urn:uuid:5f0c8a3e-7d2b-4c61-9a4e-2b8f1d6c3e70"


def q(value: str) -> str:
    return quote(value, safe="")


def jwt(claims: dict) -> str:
    def part(value):
        raw = json.dumps(value).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256'})}.{part(claims)}.sig"


class FakeAgent:
    """State and handlers of the fake agent."""

    def __init__(self, require_token: bool = True):
        self.require_token = require_token
        self.base = ""  # set once the server runs
        self.tokens_issued = 0
        self.valid_tokens: set[str] = set()
        self.requests: list[tuple[str, str, dict]] = []
        self.workflows: dict[str, dict] = {}
        self.exchanges: dict[tuple[str, str], dict] = {}
        self.credentials: dict[str, dict] = {}
        self.status_lists: dict[str, dict] = {}
        self.tenant_tokens: dict[str, str] = {}
        # With a root controller DID, VCALM calls need a signed root invocation
        self.root_did: str | None = None
        self.public_url: str | None = None  # default: base
        self.invocations: list[str] = []  # capability-invocation headers seen

    # Helpers

    async def authorized(self, request) -> bool:
        if self.root_did:
            return await self.invoked(request)
        if not self.require_token:
            return True
        header = request.headers.get("Authorization", "")
        return header.startswith("Bearer ") and header[7:] in self.valid_tokens

    async def invoked(self, request) -> bool:
        """Verify a root capability invocation (as the plugin's zcap check)."""
        public = self.public_url or self.base
        header = request.headers.get("Authorization", "")
        if not header.startswith("Signature "):
            return False
        params = dict(re.findall(r'([A-Za-z]+)="([^"]*)"', header))
        names = params["headers"].split()
        required = [
            "(key-id)",
            "(created)",
            "(expires)",
            "(request-target)",
            "host",
            "capability-invocation",
        ]
        if request.body_exists:
            required += ["content-type", "digest"]
            body = await request.read()
            digest = (
                base64.urlsafe_b64encode(b"\x12\x20" + hashlib.sha256(body).digest())
                .decode()
                .rstrip("=")
            )
            if request.headers.get("Digest") != "mh=u" + digest:
                return False
        if any(name not in names for name in required):
            return False
        if request.headers.get("Host") != urlsplit(public).netloc:
            return False
        now = time.time()
        if int(params["created"]) > now + 300 or int(params["expires"]) < now - 300:
            return False
        did, _, fragment = params["keyId"].partition("#")
        if did != self.root_did or fragment != did[len("did:key:") :]:
            return False
        pseudo = {
            "(key-id)": params["keyId"],
            "(created)": params["created"],
            "(expires)": params["expires"],
            "(request-target)": f"{request.method.lower()} {request.raw_path}",
        }
        text = "\n".join(
            f"{n}: {pseudo[n] if n in pseudo else request.headers[n]}" for n in names
        )
        public_key = Ed25519PublicKey.from_public_bytes(
            base58.b58decode(fragment[1:])[2:]
        )
        try:
            public_key.verify(base64.b64decode(params["signature"]), text.encode())
        except InvalidSignature:
            return False
        match = re.match(r"/(issuers|verifiers|holders|statuses)/[^/]+", request.path)
        target = public + (match.group(0) if match else "/workflows")
        action = "read" if request.method == "GET" else "write"
        invocation = request.headers.get("Capability-Invocation", "")
        self.invocations.append(invocation)
        return invocation == f'zcap id="urn:zcap:root:{q(target)}",action="{action}"'

    def admin_ok(self, request) -> bool:
        if request.headers.get("x-api-key") == API_KEY:
            return True
        header = request.headers.get("Authorization", "")
        return header[7:] in self.tenant_tokens.values()

    async def record(self, request):
        body = await request.json() if request.body_exists else None
        self.requests.append((request.method, request.path, body))
        return body

    # OAuth

    async def token(self, request):
        auth = request.headers.get("Authorization", "")
        expected = base64.b64encode(":".join(CLIENT).encode()).decode()
        if auth != f"Basic {expected}":
            return web.json_response({"error": "invalid_client"}, status=401)
        self.tokens_issued += 1
        token = f"token-{self.tokens_issued}"
        self.valid_tokens.add(token)
        return web.json_response(
            {"access_token": token, "token_type": "Bearer", "expires_in": 3600}
        )

    @staticmethod
    def problem(status, detail):
        return web.json_response(
            {"type": "about:blank", "title": "Error", "detail": detail}, status=status
        )

    # VCALM

    def vcalm(self, handler):
        async def run(request):
            if not await self.authorized(request):
                return self.problem(401, "no token")
            return await handler(request)

        return run

    async def create_workflow(self, request):
        body = await self.record(request)
        workflow_id = body.get("id") or f"w{len(self.workflows) + 1}"
        self.workflows[workflow_id] = {"id": workflow_id, **body}
        url = f"{self.base}/workflows/{q(workflow_id)}"
        return web.json_response(
            {"id": workflow_id}, status=201, headers={"Location": url}
        )

    async def get_workflow(self, request):
        workflow = self.workflows.get(request.match_info["w"])
        if workflow is None:
            return self.problem(404, "workflow not found")
        return web.json_response({"config": workflow})

    async def create_exchange(self, request):
        await self.record(request)
        workflow_id = request.match_info["w"]
        if workflow_id not in self.workflows:
            return self.problem(404, "workflow not found")
        exchange_id = f"x{len(self.exchanges) + 1}"
        self.add_exchange(workflow_id, exchange_id)
        url = f"{self.base}/workflows/{q(workflow_id)}/exchanges/{exchange_id}"
        return web.json_response({}, status=201, headers={"Location": url})

    def add_exchange(self, workflow_id, exchange_id, state="pending"):
        self.exchanges[(workflow_id, exchange_id)] = {
            "id": exchange_id,
            "step": "start",
            "state": state,
            "sequence": 0,
            "expires": "2030-01-01T00:00:00Z",
            "variables": {"private": "not listed"},
        }

    async def get_exchange(self, request):
        exchange = self.exchanges.get((request.match_info["w"], request.match_info["x"]))
        if exchange is None:
            return self.problem(404, "exchange not found")
        return web.json_response(exchange)

    async def exchange_protocols(self, request):
        key = (request.match_info["w"], request.match_info["x"])
        if key not in self.exchanges:
            return self.problem(404, "exchange not found")
        url = f"{self.base}/workflows/{q(key[0])}/exchanges/{q(key[1])}"
        return web.json_response(
            {
                "protocols": {
                    "vcapi": url,
                    "inviteRequest": url + "/invite-request/response",
                }
            }
        )

    async def exchange_request(self, request):
        return web.json_response({"verifiablePresentationRequest": {"query": []}})

    async def issue(self, request):
        body = await self.record(request)
        credential = {**body["credential"], "issuer": "did:key:z6MkIssuer"}
        if "id" in credential:
            self.credentials[credential["id"]] = {
                "issuer": request.match_info["i"],
                "verifiableCredential": credential,
            }
        return web.json_response({"verifiableCredential": credential}, status=201)

    async def get_credential(self, request):
        found = self.credentials.get(request.match_info["id"])
        if found is None or found["issuer"] != request.match_info["i"]:
            return self.problem(404, "credential not found")
        return web.json_response({"verifiableCredential": found["verifiableCredential"]})

    async def delete_credential(self, request):
        if self.credentials.pop(request.match_info["id"], None) is None:
            return self.problem(404, "credential not found")
        return web.Response(status=204)

    async def verify(self, request):
        await self.record(request)
        return web.json_response({"verified": True})

    async def presentations(self, request):
        return web.json_response([{"id": "urn:vp:1", "type": ["VerifiablePresentation"]}])

    async def create_presentation(self, request):
        body = await self.record(request)
        return web.json_response({"verifiablePresentation": body["presentation"]}, 201)

    async def create_status_list(self, request):
        await self.record(request)
        status_id = request.match_info["s"]
        list_id = f"l{len(self.status_lists) + 1}"
        url = f"{self.base}/statuses/{q(status_id)}/status-lists/{list_id}"
        self.status_lists[f"{status_id}/{list_id}"] = {
            "id": list_id,
            "statusId": status_id,
            "url": url,
            "statusPurpose": "revocation",
            "allocated": 0,
            "version": 0,
            "validFrom": "2026-12-17T00:00:00Z",
        }
        return web.json_response({"id": url}, status=201, headers={"Location": url})

    async def get_status_list(self, request):
        key = f"{request.match_info['s']}/{request.match_info['l']}"
        if key not in self.status_lists:
            return self.problem(404, "status list not found")
        return web.json_response({"id": self.status_lists[key]["url"], "type": ["VC"]})

    async def update_status(self, request):
        await self.record(request)
        return web.Response(status=200)

    async def resolve(self, request):
        did = request.match_info["did"]
        return web.json_response(
            {"didDocument": {"id": did}, "didResolutionMetadata": {}},
            content_type="application/did-resolution",
        )

    # Admin

    def page(self, request, results):
        limit = int(request.query.get("limit", 100))
        offset = int(request.query.get("offset", 0))
        return web.json_response({"results": results[offset : offset + limit]})

    def admin(self, handler):
        async def run(request):
            if not self.admin_ok(request):
                return web.Response(status=401, text="401: Unauthorized")
            return await handler(request)

        return run

    async def admin_workflows(self, request):
        return self.page(
            request,
            [
                {
                    "id": w,
                    "url": f"{self.base}/workflows/{q(w)}",
                    "initialStep": "start",
                    "steps": ["start"],
                }
                for w in sorted(self.workflows)
            ],
        )

    async def admin_exchanges(self, request):
        workflow_id = request.match_info["w"]
        if workflow_id not in self.workflows:
            return web.Response(status=404)
        return self.page(
            request,
            [
                {
                    **{k: v for k, v in x.items() if k != "variables"},
                    "url": f"{self.base}/workflows/{q(w)}/exchanges/{q(x['id'])}",
                }
                for (w, _), x in sorted(self.exchanges.items())
                if w == workflow_id
            ],
        )

    async def admin_credentials(self, request):
        return self.page(
            request,
            [
                {
                    "id": cid,
                    "issuerId": c["issuer"],
                    "type": c["verifiableCredential"].get("type"),
                    "validFrom": None,
                }
                for cid, c in sorted(self.credentials.items())
            ],
        )

    async def admin_status_lists(self, request):
        return self.page(request, [s for _, s in sorted(self.status_lists.items())])

    async def admin_identifiers(self, request):
        return self.page(
            request,
            [
                {
                    "id": "did:key:z6MkRdfc",
                    "role": "issuer",
                    "instance": "rdfc",
                    "verificationMethod": "did:key:z6MkRdfc#z6MkRdfc",
                    "cryptosuites": ["eddsa-rdfc-2022"],
                },
                {
                    "id": "did:key:z6MkIssuer",
                    "role": "issuer",
                    "instance": "status",
                    "verificationMethod": "did:key:z6MkIssuer#z6MkIssuer",
                    "cryptosuites": ["eddsa-rdfc-2022"],
                    "status": {
                        "service": "default",
                        "statusPurposes": ["revocation"],
                        "indexAllocator": ALLOCATOR,
                    },
                },
                {
                    "id": "did:key:z6MkMulti",
                    "role": "issuer",
                    "instance": "multi",
                    "verificationMethod": "did:key:z6MkMulti#z6MkMulti",
                    "cryptosuites": ["eddsa-rdfc-2022", "eddsa-jcs-2022"],
                },
                {
                    "id": "did:key:z6MkIssuer",
                    "role": "status",
                    "instance": "default",
                    "issuer": "status",
                },
                {
                    "id": "did:key:z6MkHolder",
                    "role": "holder",
                    "instance": "default",
                    "verificationMethod": "did:key:z6MkHolder#z6MkHolder",
                },
            ],
        )

    async def tenant_token(self, request):
        if request.headers.get("x-api-key") != API_KEY:
            return web.Response(status=401)
        body = await request.json()
        wallet_id = request.match_info["wallet_id"]
        if body.get("wallet_key") != "wallet-key":
            return web.Response(status=401)
        token = jwt({"wallet_id": wallet_id})
        self.tenant_tokens[wallet_id] = token
        return web.json_response({"token": token})

    def app(self) -> web.Application:
        app = web.Application()
        v, a = self.vcalm, self.admin
        exchange = "/workflows/{w}/exchanges/{x}"
        app.add_routes(
            [
                web.post("/oauth2/token", self.token),
                web.post("/workflows", v(self.create_workflow)),
                web.get("/workflows/{w}", v(self.get_workflow)),
                web.post("/workflows/{w}/exchanges", v(self.create_exchange)),
                web.get(exchange, v(self.get_exchange)),
                # Open, as on the agent
                web.get(exchange + "/protocols", self.exchange_protocols),
                web.get(exchange + "/request", self.exchange_request),
                web.post("/issuers/{i}/credentials/issue", v(self.issue)),
                web.get("/issuers/{i}/credentials/{id:.+}", v(self.get_credential)),
                web.delete("/issuers/{i}/credentials/{id:.+}", v(self.delete_credential)),
                web.post("/verifiers/{v}/credentials/verify", v(self.verify)),
                web.post("/verifiers/{v}/presentations/verify", v(self.verify)),
                web.get("/holders/{h}/presentations", v(self.presentations)),
                web.post("/holders/{h}/presentations", v(self.create_presentation)),
                web.post("/statuses/{s}/status-lists", v(self.create_status_list)),
                web.get("/statuses/{s}/status-lists/{l}", self.get_status_list),
                web.post("/statuses/{s}/credentials/status", v(self.update_status)),
                web.get("/1.0/identifiers/{did:.+}", self.resolve),
                web.get("/w3c/vcalm/workflows", a(self.admin_workflows)),
                web.get("/w3c/vcalm/workflows/{w}/exchanges", a(self.admin_exchanges)),
                web.get("/w3c/vcalm/credentials", a(self.admin_credentials)),
                web.get("/w3c/vcalm/status-lists", a(self.admin_status_lists)),
                web.get("/w3c/vcalm/identifiers", a(self.admin_identifiers)),
                web.post("/multitenancy/wallet/{wallet_id}/token", self.tenant_token),
            ]
        )
        return app
