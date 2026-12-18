"""The DID URL dereferencer: the dereferencing algorithm and its handlers.

Spec: 5. DID URL Dereferencing
https://www.w3.org/TR/did-resolution/#dereferencing

"All conformant DID-enabled applications MUST execute the steps in this
algorithm. The only required inputs are the DID URL to be dereferenced, the
context in which that DID URL is being used, and configuration details
regarding any preferred resolvers and available handlers." The spec marks
the algorithm as at risk.

Not implemented yet: each function below names a step of the algorithm and
raises NotImplementedError. Parameter names follow the inputs the spec
states for each step.
"""

from .models import ResolutionOptions, ResolutionResult


async def dereference(did_url: str, *, profile=None):
    """Dereference a DID URL: the five steps of the algorithm, in order.

    Spec: DID URL Dereferencing Algorithm
    https://www.w3.org/TR/did-resolution/#dereferencing-algorithm
    """
    raise NotImplementedError


def prepare_for_resolution(did_url: str) -> tuple[str, ResolutionOptions]:
    """Validate the DID URL, extract its DID and prepare resolution options.

    Spec: Prepare for Resolution
    https://www.w3.org/TR/did-resolution/#prepare-for-resolution
    """
    raise NotImplementedError


async def resolve_the_did(
    did: str, resolution_options: ResolutionOptions, *, profile=None
) -> ResolutionResult:
    """Resolve the DID of the DID URL with the resolver for its method.

    Spec: Resolve the DID
    https://www.w3.org/TR/did-resolution/#resolve-the-did
    """
    raise NotImplementedError


def determine_handling_strategy(did_url: str, resolution_result: ResolutionResult):
    """Choose the handling strategy for the DID URL.

    The steps, in order: Services, PathHandlers, Document Properties,
    Method-Specific, Query Parameters, Metadata, then Default DID Document.
    Spec: Determine Handling Strategy
    https://www.w3.org/TR/did-resolution/#determine-handling-strategy
    """
    raise NotImplementedError


async def invoke_the_handler(
    strategy, did_url: str, resolution_result: ResolutionResult, selected=None
):
    """Run the handler that implements the strategy.

    Spec: Invoke the Handler
    https://www.w3.org/TR/did-resolution/#invoke-the-handler
    """
    raise NotImplementedError


def use_the_handler_result(handler_result):
    """Complete dereferencing with the handler's result.

    Spec: Use the Handler Result
    https://www.w3.org/TR/did-resolution/#use-the-handler-result
    """
    raise NotImplementedError


def select_service(did_url: str, did_document: dict) -> dict:
    """Select the service named by the DID URL's service parameter.

    Spec: Service Selection Algorithm
    https://www.w3.org/TR/did-resolution/#service-selection-algorithm
    """
    raise NotImplementedError


async def default_service_handler(did_url: str, service: dict):
    """Build and try the service endpoint URLs of a selected service.

    Spec: Default Service Handler
    https://www.w3.org/TR/did-resolution/#default-service-handler
    """
    raise NotImplementedError


def match_path_handler(did_url: str, did_document: dict) -> list[dict]:
    """The path handler objects whose paths match the DID URL's path.

    Spec: PathHandler Path Matching Algorithm
    https://www.w3.org/TR/did-resolution/#pathHandler-path-matching-algorithm
    """
    raise NotImplementedError


def return_did_document(resolution_result: ResolutionResult) -> dict:
    """The DID document from the resolution result (the default strategy).

    Spec: Return DID Document
    https://www.w3.org/TR/did-resolution/#return-did-document-dereferencing-algorithm
    """
    raise NotImplementedError
