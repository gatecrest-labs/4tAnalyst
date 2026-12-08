"""Redact secret-bearing fields from config objects before returning them."""

from __future__ import annotations

from typing import Any

REDACTED = "[REDACTED]"
_SECRET_KEYS = frozenset({"password", "passwd", "psksecret", "secret"})


def redact_secrets(value: Any) -> Any:
    """Return a deep copy of ``value`` with secret-key values replaced.

    Dict keys are matched case-insensitively against ``_SECRET_KEYS``;
    dicts and lists are walked at any depth. The input is never mutated.
    """
    if isinstance(value, dict):
        return {
            k: REDACTED if isinstance(k, str) and k.lower() in _SECRET_KEYS
            else redact_secrets(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_secrets(v) for v in value]
    return value
