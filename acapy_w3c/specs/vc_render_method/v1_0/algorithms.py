"""Algorithms for processing render method payloads."""


async def summary_payload_processing(payload: dict, credential: dict) -> dict:
    """Process a summary render suite payload.

    Spec: 3.1 Summary Payload Processing
    https://www.w3.org/TR/vc-render-method/#summary-payload-processing
    """
    raise NotImplementedError


async def html_payload_processing(payload: str, credential: dict) -> str:
    """Process an html render suite payload.

    Spec: 3.2 HTML Payload Processing
    https://www.w3.org/TR/vc-render-method/#html-payload-processing
    """
    raise NotImplementedError
