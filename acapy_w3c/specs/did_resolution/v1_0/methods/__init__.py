"""DID method drivers: one module per supported DID method.

A driver module sets ``METHOD`` (the method name), ``SUPPORTED_OPTIONS``
(the resolution option names it accepts) and defines
``async resolve(did, resolution_options) -> ResolutionResult``, the method's
Read operation. The result carries the DID document and its metadata; the
resolve algorithm adds the resolution metadata. A driver reports a failure
by raising ``MethodError``.
"""


class MethodError(Exception):
    """A DID method's Read operation failed with a DID Resolution error."""

    def __init__(self, name: str, detail: str):
        """Store the error name from DID Resolution section 8 and a detail."""
        super().__init__(detail)
        self.name = name
        self.detail = detail
