"""VCALM HTTP API endpoints.

Spec: 3. HTTP API
https://www.w3.org/TR/vcalm/#http-api

Each instance service is mounted on the plugin's public server under its
instance: issuer instances at ``/issuers/{issuerId}``, verifiers at
``/verifiers/{verifierId}``, holders at ``/holders/{holderId}``, status
instances at ``/statuses/{statusId}`` (VCALM 2.3 Instances: "the
/credentials/issue endpoint can be provided at the end of a longer URL such
as /instances/12345/credentials/issue"). The workflow service is at
``/workflows`` and the coordinator's interaction URLs at ``/interactions``
(``workflows/interactions.py``).
The OAuth 2.0 token endpoint is ``/oauth2/token``.
"""

from aiohttp import web

from .auth import oauth2
from .services import holder, issuer, status, verifier, workflow
from .workflows import callbacks, interactions

ISSUER = "/issuers/{issuerId}"
VERIFIER = "/verifiers/{verifierId}"
HOLDER = "/holders/{holderId}"
STATUS = "/statuses/{statusId}"
WORKFLOW = "/workflows/{localWorkflowId}"
EXCHANGE = WORKFLOW + "/exchanges/{localExchangeId}"


def register(app: web.Application) -> None:
    """Add the VCALM routes, and the OAuth 2.0 check, to the public server's app."""
    app.middlewares.append(oauth2.middleware)
    app.add_routes(
        [
            # 2.4 Authorization: OAuth 2.0 (client credentials)
            web.post("/oauth2/token", oauth2.token),
            web.get(
                "/.well-known/oauth-authorization-server",
                oauth2.metadata,
                allow_head=False,
            ),
            # 3.2 Issuing
            web.get(ISSUER, issuer.describe_issuer, allow_head=False),
            web.post(ISSUER + "/credentials/issue", issuer.issue_credential),
            web.get(
                ISSUER + "/credentials/{id:.+}", issuer.get_credential, allow_head=False
            ),
            web.delete(ISSUER + "/credentials/{id:.+}", issuer.delete_credential),
            # 3.3 Verifying
            web.post(VERIFIER + "/credentials/verify", verifier.verify_credential),
            web.post(VERIFIER + "/presentations/verify", verifier.verify_presentation),
            web.post(VERIFIER + "/challenges", verifier.create_challenge),
            # 3.5 Presenting
            web.post(HOLDER + "/credentials/derive", holder.derive_credential),
            web.post(HOLDER + "/presentations", holder.create_presentation),
            web.get(
                HOLDER + "/presentations", holder.get_presentations, allow_head=False
            ),
            web.get(
                HOLDER + "/presentations/{id:.+}",
                holder.get_presentation,
                allow_head=False,
            ),
            web.delete(HOLDER + "/presentations/{id:.+}", holder.delete_presentation),
            # 3.6 Workflows and Exchanges
            web.post("/workflows", workflow.create_workflow),
            web.get(WORKFLOW, workflow.get_workflow, allow_head=False),
            web.post(WORKFLOW + "/exchanges", workflow.create_exchange),
            web.get(EXCHANGE, workflow.get_exchange_state, allow_head=False),
            web.post(EXCHANGE, workflow.participate),
            web.get(
                EXCHANGE + "/protocols",
                workflow.get_exchange_protocols,
                allow_head=False,
            ),
            web.get(
                EXCHANGE + "/request", workflow.get_current_request, allow_head=False
            ),
            web.post(
                EXCHANGE + "/invite-request/response",
                workflow.invite_request_response,
            ),
            web.post("/callbacks/{localCallbackId}", callbacks.receive_callback),
            # 3.7 Initiating Interactions
            web.post("/interactions", interactions.create_interaction),
            web.get(
                "/interactions/{interactionId}",
                interactions.get_interaction,
                allow_head=False,
            ),
            # Appendix E Status
            web.post(STATUS + "/status-lists", status.create_status_list),
            web.get(
                STATUS + "/status-lists/{id}", status.get_status_list, allow_head=False
            ),
            web.post(STATUS + "/credentials/status", status.update_status),
        ]
    )
