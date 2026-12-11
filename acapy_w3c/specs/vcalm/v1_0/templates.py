"""Workflow templates: step templates and credential templates.

Spec: VCALM v1.0, 3.6.1 Create Workflow. Templates have a ``type`` and a
``template`` string; the OpenAPI lists ``jsonata`` as the type of credential
templates, and the examples (Example 16, Appendix F) use it for step
templates too. A template is evaluated with the exchange's variables
(``results`` included) as its input.
"""

import copy
import re

import jsonata

JSONATA = "jsonata"
JSON_POINTER = re.compile(r"(/([^/~]|~[01])*)*")


class TemplateError(Exception):
    """A template that is not understood or does not evaluate."""


def check_template(template, where: str) -> None:
    """A template object with a known type and a string template."""
    if not isinstance(template, dict):
        raise TemplateError(f"{where} is not an object")
    if template.get("type") != JSONATA:
        raise TemplateError(f"{where}.type is not {JSONATA!r}")
    if not isinstance(template.get("template"), str):
        raise TemplateError(f"{where}.template is not a string")
    try:
        jsonata.Jsonata(template["template"])
    except Exception as error:  # noqa: BLE001 - the library raises its own types
        raise TemplateError(f"{where}.template does not parse: {error}") from error


def evaluate(template: dict, variables: dict):
    """The value of a template for the exchange variables."""
    try:
        result = jsonata.Jsonata(template["template"]).evaluate(copy.deepcopy(variables))
    except Exception as error:  # noqa: BLE001
        raise TemplateError(f"the template did not evaluate: {error}") from error
    return result


def resolve_pointer(document: dict, pointer: str):
    """The value at a JSON Pointer (RFC 6901), or None."""
    value = document
    for token in pointer.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict) and token in value:
            value = value[token]
        elif isinstance(value, list) and token.isdigit() and int(token) < len(value):
            value = value[int(token)]
        else:
            return None
    return value


def is_variable_reference(value) -> bool:
    """Whether a value names a variable.

    3.6.1 result: "either the name of a top-level variable in the exchange's
    variables object or a JSON pointer to any variable".
    """
    return (
        isinstance(value, str)
        and bool(value)
        and (not value.startswith("/") or JSON_POINTER.fullmatch(value) is not None)
    )


def store(variables: dict, reference: str, value) -> None:
    """Set a top-level variable, or the value at a JSON Pointer."""
    if not reference.startswith("/"):
        variables[reference] = value
        return
    tokens = [t.replace("~1", "/").replace("~0", "~") for t in reference.split("/")[1:]]
    target = variables
    for token in tokens[:-1]:
        target = target.setdefault(token, {})
    target[tokens[-1]] = value
