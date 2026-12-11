"""Driver for the did:key method.

Method spec: https://w3c-ccg.github.io/did-key-spec/

The driver must support P-521 keys (multicodec ``0x1202``), among other
key types.
"""

from ..models import ResolutionOptions, ResolutionResult

METHOD = "key"


async def resolve(did: str, resolution_options: ResolutionOptions) -> ResolutionResult:
    """Build the DID document for a did:key DID."""
    raise NotImplementedError
