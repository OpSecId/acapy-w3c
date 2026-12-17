"""Workflow configurations: the checks made when a workflow is created.

Spec: VCALM v1.0, 3.6.1 Create Workflow
https://www.w3.org/TR/vcalm/#create-workflow

The request schema is CreateWorkflowRequest in the OpenAPI document. A step
is either StepData or ``{"stepTemplate": ...}`` ("Either this must be
present or the other step data must be present, but not both sets"). A step
made from a template is checked again, as StepData, when an exchange
evaluates it (see ``workflows.current_step``).
"""

from jsonschema import Draft202012Validator, SchemaError

from ....vc_data_model.v2_0.validation import is_url
from . import templates
from .presentation_request import request_problems
from .templates import TemplateError

# CreateWorkflowRequest properties
WORKFLOW_KEYS = {
    "id",
    "initialStep",
    "controller",
    "authorization",
    "credentialTemplates",
    "steps",
}
# StepData properties, plus acceptedEncryption: this implementation's step
# field that asks the holder to encrypt the response (VCALM defines none)
STEP_KEYS = {
    "createChallenge",
    "verifiablePresentationRequest",
    "verifiablePresentation",
    "redirectUrl",
    "callback",
    "issueRequests",
    "presentationSchema",
    "verifyPresentationResponseSchema",
    "nextStep",
    "openId",
    "acceptedEncryption",
}
ISSUE_REQUEST_KEYS = {
    "credentialTemplateId",
    "credentialTemplateIndex",
    "variables",
    "result",
}
JSON_SCHEMA = "JsonSchema"


def workflow_problems(body: dict) -> list[str]:
    """The ways a create workflow request breaks 3.6.1 (empty if none)."""
    unknown = sorted(set(body) - WORKFLOW_KEYS)
    if unknown:
        return ["properties this service does not understand: " + ", ".join(unknown)]
    problems = []
    if "id" in body and not (isinstance(body["id"], str) and body["id"]):
        problems.append("id is not a non-empty string")
    if "controller" in body and not isinstance(body["controller"], str):
        problems.append("controller is not a string")
    problems.extend(authorization_problems(body.get("authorization")))
    problems.extend(credential_template_problems(body.get("credentialTemplates")))
    # steps: "Passing the steps object is REQUIRED."
    steps = body.get("steps")
    if not isinstance(steps, dict) or not steps:
        problems.append("steps is not an object with one or more steps")
        return problems
    # initialStep: "The step from the above set that the exchange starts on.
    # Passing initialStep is REQUIRED."
    if body.get("initialStep") not in steps:
        problems.append("initialStep is not the name of one of the steps")
    for name, step in steps.items():
        problems.extend(
            f"steps.{name}: {problem}" for problem in step_problems(step, body)
        )
    return problems


def authorization_problems(authorization) -> list[str]:
    """authorization: "It MUST be an object of the following form: oauth2"."""
    if authorization is None:
        return []
    if not isinstance(authorization, dict) or set(authorization) - {"oauth2"}:
        return ["authorization is not an object with only oauth2"]
    oauth2 = authorization.get("oauth2", {})
    if not isinstance(oauth2, dict) or (
        "issuerConfigUrl" in oauth2 and not is_url(oauth2["issuerConfigUrl"])
    ):
        return ["authorization.oauth2.issuerConfigUrl is not a URL"]
    return []


def credential_template_problems(items) -> list[str]:
    """credentialTemplates: "each item MUST be an object" with a template."""
    if items is None:
        return []
    if not isinstance(items, list):
        return ["credentialTemplates is not an array"]
    problems = []
    for index, item in enumerate(items):
        where = f"credentialTemplates[{index}]"
        if isinstance(item, dict) and "id" in item and not isinstance(item["id"], str):
            problems.append(f"{where}.id is not a string")
        try:
            templates.check_template(item, where)
        except TemplateError as error:
            problems.append(str(error))
    return problems


def step_problems(step, workflow: dict) -> list[str]:
    """The ways a step configuration breaks 3.6.1."""
    if not isinstance(step, dict):
        return ["is not an object"]
    if "stepTemplate" in step:
        # "Either this must be present or the other step data must be
        # present, but not both sets."
        if len(step) > 1:
            return ["has both stepTemplate and other step data"]
        try:
            templates.check_template(step["stepTemplate"], "stepTemplate")
        except TemplateError as error:
            return [str(error)]
        return []
    return step_data_problems(step, workflow)


def step_data_problems(step: dict, workflow: dict) -> list[str]:
    """StepData: the step fields this service understands, each well formed."""
    unknown = sorted(set(step) - STEP_KEYS)
    if unknown:
        return ["properties this service does not understand: " + ", ".join(unknown)]
    if "openId" in step:
        return ["openId: this service does not support OID4VCI or OID4VP"]
    problems = []
    if "createChallenge" in step and not isinstance(step["createChallenge"], bool):
        problems.append("createChallenge is not a boolean")
    if "verifiablePresentationRequest" in step:
        problems.extend(
            f"verifiablePresentationRequest: {problem}"
            for problem in request_problems(step["verifiablePresentationRequest"])
        )
    problems.extend(output_problems(step))
    problems.extend(issue_request_problems(step.get("issueRequests"), workflow))
    for name in ("presentationSchema", "verifyPresentationResponseSchema"):
        if name in step:
            problems.extend(schema_problems(step[name], name))
    # nextStep: "The name of the next step in the sequence."
    if "nextStep" in step and step["nextStep"] not in (workflow.get("steps") or {}):
        problems.append("nextStep is not the name of one of the steps")
    problems.extend(encryption_problems(step.get("acceptedEncryption")))
    return problems


def output_problems(step: dict) -> list[str]:
    """The verifiablePresentation, redirectUrl and callback step fields."""
    problems = []
    if not isinstance(step.get("verifiablePresentation", {}), dict):
        problems.append("verifiablePresentation is not an object")
    if "redirectUrl" in step and not is_url(step["redirectUrl"]):
        problems.append("redirectUrl is not a URL")
    # callback: "It MUST be an object of the following form: url"
    if "callback" in step and not (
        isinstance(step["callback"], dict) and is_url(step["callback"].get("url"))
    ):
        problems.append("callback is not an object with a url")
    return problems


def issue_request_problems(items, workflow: dict) -> list[str]:
    """issueRequests: each names a credential template of the workflow."""
    if items is None:
        return []
    if not isinstance(items, list):
        return ["issueRequests is not an array"]
    problems = []
    for index, item in enumerate(items):
        where = f"issueRequests[{index}]"
        if not isinstance(item, dict) or set(item) - ISSUE_REQUEST_KEYS:
            problems.append(f"{where} is not an issue request")
            continue
        if find_template(workflow, item) is None:
            problems.append(f"{where} does not name one of the credentialTemplates")
        variables = item.get("variables", {})
        if not isinstance(variables, (str, dict)):
            problems.append(f"{where}.variables is not a string or an object")
        # result: "The value MUST be either the name of a top-level variable
        # in the exchange's variables object or a JSON pointer to any
        # variable within the exchange's variables object."
        if "result" in item and not templates.is_variable_reference(item["result"]):
            problems.append(f"{where}.result is not a variable name or JSON pointer")
    return problems


def find_template(workflow: dict, issue_request: dict):
    """The credential template an issue request names, or None.

    credentialTemplateId: "The ID of the item in workflow.credentialTemplates";
    credentialTemplateIndex: "The index of the item".
    """
    items = workflow.get("credentialTemplates") or []
    if "credentialTemplateId" in issue_request:
        wanted = issue_request["credentialTemplateId"]
        return next(
            (t for t in items if isinstance(t, dict) and t.get("id") == wanted), None
        )
    index = issue_request.get("credentialTemplateIndex")
    if isinstance(index, str) and index.isdigit():
        index = int(index)
    if isinstance(index, int) and not isinstance(index, bool) and index < len(items):
        return items[index]
    return None


def schema_problems(value, name: str) -> list[str]:
    """presentationSchema: "type: The value MUST be JsonSchema"."""
    if not isinstance(value, dict) or value.get("type") != JSON_SCHEMA:
        return [f"{name}.type is not {JSON_SCHEMA} (no other type is supported)"]
    schema = value.get("jsonSchema")
    if not isinstance(schema, dict):
        return [f"{name}.jsonSchema is not an object"]
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as error:
        return [f"{name}.jsonSchema is not a JSON Schema: {error.message}"]
    return []


def encryption_problems(value) -> list[str]:
    """The acceptedEncryption step field: ``{"required": <boolean>}``."""
    if value is None:
        return []
    if (
        not isinstance(value, dict)
        or set(value) != {"required"}
        or not isinstance(value["required"], bool)
    ):
        return ["acceptedEncryption is not an object with a boolean required"]
    return []
