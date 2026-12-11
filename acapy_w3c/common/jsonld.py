"""JSON-LD document loader shared by every spec.

JSON-LD processing itself uses pyld. This module will provide the document
loader: it serves the contexts the specs use from local copies and never
fetches a context over the network.

See VC Data Integrity 1.0:
- 2.4.1 Validating Contexts
  https://www.w3.org/TR/vc-data-integrity/#validating-contexts
- 5.14 Network Requests
  https://www.w3.org/TR/vc-data-integrity/#network-requests
"""


def document_loader(url: str, options: dict | None = None) -> dict:
    """Return the remote document for a known context URL."""
    raise NotImplementedError
