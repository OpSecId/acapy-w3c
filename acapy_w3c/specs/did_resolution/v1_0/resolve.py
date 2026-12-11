"""The DID resolution function and its algorithm.

Spec: 4. DID Resolution
https://www.w3.org/TR/did-resolution/#resolving
"""

from .models import ResolutionOptions, ResolutionResult


async def resolve(did: str, resolution_options: ResolutionOptions) -> ResolutionResult:
    """Resolve a DID to a DID document, with its metadata.

    Implements the DID Resolution Algorithm.
    Spec: 4.4 DID Resolution Algorithm
    https://www.w3.org/TR/did-resolution/#resolving-algorithm
    """
    raise NotImplementedError
