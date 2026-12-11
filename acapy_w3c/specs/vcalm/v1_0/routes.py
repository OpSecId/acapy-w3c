"""VCALM HTTP API endpoints.

Spec: 3. HTTP API
https://www.w3.org/TR/vcalm/#http-api

The routes are defined here but not registered with any server yet. Where
they run and how they are authorized is still to be designed.
"""

from aiohttp import web


async def issue_credential(request: web.Request) -> web.Response:
    """Issue a credential.

    POST /credentials/issue
    Spec: 3.2.1 Issue Credential
    https://www.w3.org/TR/vcalm/#issue-credential
    """
    raise NotImplementedError


async def get_credential(request: web.Request) -> web.Response:
    """Get a specific credential.

    GET /credentials/{id}
    Spec: 3.2.2 Get a Specific Credential
    https://www.w3.org/TR/vcalm/#get-a-specific-credential
    """
    raise NotImplementedError


async def delete_credential(request: web.Request) -> web.Response:
    """Delete a specific credential.

    DELETE /credentials/{id}
    Spec: 3.2.3 Delete a Specific Credential
    https://www.w3.org/TR/vcalm/#delete-a-specific-credential
    """
    raise NotImplementedError


async def verify_credential(request: web.Request) -> web.Response:
    """Verify a credential.

    POST /credentials/verify
    Spec: 3.3.1 Verify Credential
    https://www.w3.org/TR/vcalm/#verify-credential
    """
    raise NotImplementedError


async def verify_presentation(request: web.Request) -> web.Response:
    """Verify a presentation.

    POST /presentations/verify
    Spec: 3.3.2 Verify Presentation
    https://www.w3.org/TR/vcalm/#verify-presentation
    """
    raise NotImplementedError


async def create_challenge(request: web.Request) -> web.Response:
    """Create a challenge.

    POST /challenges
    Spec: 3.3.3 Create Challenge
    https://www.w3.org/TR/vcalm/#create-challenge
    """
    raise NotImplementedError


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


ROUTES = [
    web.post("/credentials/issue", issue_credential),
    web.get("/credentials/{id}", get_credential),
    web.delete("/credentials/{id}", delete_credential),
    web.post("/credentials/verify", verify_credential),
    web.post("/presentations/verify", verify_presentation),
    web.post("/challenges", create_challenge),
    web.post("/credentials/derive", derive_credential),
    web.post("/presentations", create_presentation),
    web.get("/presentations", get_presentations),
    web.get("/presentations/{id}", get_presentation),
    web.delete("/presentations/{id}", delete_presentation),
    web.post("/workflows", create_workflow),
    web.get("/workflows/{localWorkflowId}", get_workflow_configuration),
    web.post("/workflows/{localWorkflowId}/exchanges", create_exchange),
    web.get(
        "/workflows/{localWorkflowId}/exchanges/{localExchangeId}/protocols",
        get_exchange_protocols,
    ),
    web.get(
        "/workflows/{localWorkflowId}/exchanges/{localExchangeId}/request",
        get_current_exchange_vpr,
    ),
    web.post(
        "/workflows/{localWorkflowId}/exchanges/{localExchangeId}",
        participate_in_exchange,
    ),
    web.get(
        "/workflows/{localWorkflowId}/exchanges/{localExchangeId}", get_exchange_state
    ),
    web.post("/callbacks/{localCallbackId}", exchange_step_callback),
    web.get("/interactions/{interactionId}", get_interaction),
    web.post("/{inviteId}/invite-request/response", invite_request_response),
    web.post("/status-lists", create_status_list),
    web.get("/status-lists/{id}", get_status_list),
    web.post("/credentials/status", update_status),
]


def register(app: web.Application):
    """Add the VCALM routes to an aiohttp app."""
    app.add_routes(ROUTES)
