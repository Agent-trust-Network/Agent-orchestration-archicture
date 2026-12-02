"""The single exception type raised by this package."""
from __future__ import annotations


class ContractError(ValueError):
    """A value does not conform to the Agent Assurance contracts.

    `path` is a JSON Pointer (RFC 6901) to the offending value; "" is the document root.
    """

    def __init__(self, path: str, message: str):
        self.path = path
        self.message = message
        super().__init__(f"{path or '(root)'}: {message}")


def join(path: str, token: object) -> str:
    """Append one reference token to a JSON Pointer."""
    return f"{path}/{str(token).replace('~', '~0').replace('/', '~1')}"


def type_name(value: object) -> str:
    """JSON-flavoured type name for error messages."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    return type(value).__name__
