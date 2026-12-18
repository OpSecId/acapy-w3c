"""Data models for Rendering Methods v1.0.

Field names follow the spec. Python attributes use snake_case, with the
spec's camelCase names as aliases, so serialized JSON matches the spec.
"""

from ....common.models import SpecModel


class RenderMethod(SpecModel):
    """An entry of the renderMethod property.

    Spec: 2.1 The renderMethod Property
    https://www.w3.org/TR/vc-render-method/#the-rendermethod-property
    """


class SuiteRenderMethod(SpecModel):
    """A render method of type SuiteRenderMethod.

    Spec: 2.2 SuiteRenderMethod
    https://www.w3.org/TR/vc-render-method/#suiterendermethod
    """
