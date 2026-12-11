"""VCALM HTTP API endpoints.

Spec: 3. HTTP API
https://www.w3.org/TR/vcalm/#http-api

Each service is mounted on the plugin's public server under its instance:
issuer instances at ``/issuers/{issuerId}``, the verifier at
``/verifiers/{verifierId}``, status instances at ``/statuses/{statusId}``
(VCALM 2.3 Instances: "the /credentials/issue endpoint can be provided at
the end of a longer URL such as /instances/12345/credentials/issue").
"""

from aiohttp import web

from . import issuer, status, verifier

ISSUER = "/issuers/{issuerId}"
VERIFIER = "/verifiers/{verifierId}"
STATUS = "/statuses/{statusId}"


def register(app: web.Application) -> None:
    """Add the VCALM routes to the public server's app."""
    app.add_routes(
        [
            web.get(ISSUER, issuer.describe_issuer, allow_head=False),
            web.post(ISSUER + "/credentials/issue", issuer.issue_credential),
            web.get(
                ISSUER + "/credentials/{id:.+}", issuer.get_credential, allow_head=False
            ),
            web.delete(ISSUER + "/credentials/{id:.+}", issuer.delete_credential),
            web.post(VERIFIER + "/credentials/verify", verifier.verify_credential),
            web.post(VERIFIER + "/presentations/verify", verifier.verify_presentation),
            web.post(VERIFIER + "/challenges", verifier.create_challenge),
            web.post(STATUS + "/status-lists", status.create_status_list),
            web.get(
                STATUS + "/status-lists/{id}", status.get_status_list, allow_head=False
            ),
            web.post(STATUS + "/credentials/status", status.update_status),
        ]
    )


async def derive_credential(request: web.Request) -> web.Response:
    """Derive a credential.

    POST /credentials/derive
    Spec: 3.5.1 Derive Credential
    https://www.w3.org/TR/vcalm/#derive-credential
    """
    raise NotImplementedError


async def create_presentation(request: web.Request) -> web.Response:
    """Create a presentation.

    POST /presentations
    Spec: 3.5.2 Create Presentation
    https://www.w3.org/TR/vcalm/#create-presentation
    """
    raise NotImplementedError


async def get_presentations(request: web.Request) -> web.Response:
    """Get presentations.

    GET /presentations
    Spec: 3.5.3 Get Presentations
    https://www.w3.org/TR/vcalm/#get-presentations
    """
    raise NotImplementedError


async def get_presentation(request: web.Request) -> web.Response:
    """Get a specific presentation.

    GET /presentations/{id}
    Spec: 3.5.4 Get a Specific Presentation
    https://www.w3.org/TR/vcalm/#get-a-specific-presentation
    """
    raise NotImplementedError


async def delete_presentation(request: web.Request) -> web.Response:
    """Delete a specific presentation.

    DELETE /presentations/{id}
    Spec: 3.5.5 Delete a Specific Presentation
    https://www.w3.org/TR/vcalm/#delete-a-specific-presentation
    """
    raise NotImplementedError


async def create_workflow(request: web.Request) -> web.Response:
    """Create a workflow.

    POST /workflows
    Spec: 3.6.1 Create Workflow
    https://www.w3.org/TR/vcalm/#create-workflow
    """
    raise NotImplementedError


async def get_workflow_configuration(request: web.Request) -> web.Response:
    """Get a workflow's configuration.

    GET /workflows/{localWorkflowId}
    Spec: 3.6.2 Get Workflow Configuration
    https://www.w3.org/TR/vcalm/#get-workflow-configuration
    """
    raise NotImplementedError


async def create_exchange(request: web.Request) -> web.Response:
    """Create an exchange.

    POST /workflows/{localWorkflowId}/exchanges
    Spec: 3.6.3 Create Exchange
    https://www.w3.org/TR/vcalm/#create-exchange
    """
    raise NotImplementedError


async def get_exchange_protocols(request: web.Request) -> web.Response:
    """Get the protocols an exchange supports.

    GET /workflows/{localWorkflowId}/exchanges/{localExchangeId}/protocols
    Spec: 3.6.4 Get Exchange Protocols
    https://www.w3.org/TR/vcalm/#get-exchange-protocols
    """
    raise NotImplementedError


async def get_current_exchange_vpr(request: web.Request) -> web.Response:
    """Get the exchange's current verifiable presentation request.

    GET /workflows/{localWorkflowId}/exchanges/{localExchangeId}/request
    Spec: 3.6.5 Get Current Exchange VPR
    https://www.w3.org/TR/vcalm/#get-current-exchange-vpr
    """
    raise NotImplementedError


async def participate_in_exchange(request: web.Request) -> web.Response:
    """Participate in an exchange.

    POST /workflows/{localWorkflowId}/exchanges/{localExchangeId}
    Spec: 3.6.6 Participate in an Exchange
    https://www.w3.org/TR/vcalm/#participate-in-an-exchange
    """
    raise NotImplementedError


async def get_exchange_state(request: web.Request) -> web.Response:
    """Get an exchange's state.

    GET /workflows/{localWorkflowId}/exchanges/{localExchangeId}
    Spec: 3.6.7 Get Exchange State
    https://www.w3.org/TR/vcalm/#get-exchange-state
    """
    raise NotImplementedError


async def exchange_step_callback(request: web.Request) -> web.Response:
    """Receive an exchange step callback.

    POST /callbacks/{localCallbackId}
    Spec: 3.6.8 Exchange Step Callbacks
    https://www.w3.org/TR/vcalm/#exchange-step-callbacks
    """
    raise NotImplementedError


async def get_interaction(request: web.Request) -> web.Response:
    """Get the protocols for an interaction URL.

    GET /interactions/{interactionId}
    Spec: 3.7.1 Interaction URL Format
    https://www.w3.org/TR/vcalm/#interaction-url-format
    """
    raise NotImplementedError


async def invite_request_response(request: web.Request) -> web.Response:
    """Respond to an invite request.

    POST /{inviteId}/invite-request/response
    Spec: 3.7.5 inviteRequest Interaction Protocol
    https://www.w3.org/TR/vcalm/#inviterequest-interaction-protocol
    """
    raise NotImplementedError


async def create_status_list(request: web.Request) -> web.Response:
    """Create a status list.

    POST /status-lists
    Spec: E.1 Create Status List
    https://www.w3.org/TR/vcalm/#create-status-list
    """
    raise NotImplementedError


async def get_status_list(request: web.Request) -> web.Response:
    """Get a status list.

    GET /status-lists/{id}
    Spec: E.2 Get Status List
    https://www.w3.org/TR/vcalm/#get-status-list
    """
    raise NotImplementedError


async def update_status(request: web.Request) -> web.Response:
    """Update a credential's status.

    POST /credentials/status
    Spec: E.3 Update Status
    https://www.w3.org/TR/vcalm/#update-status
    """
    raise NotImplementedError
