"""redact_secrets: deep-copy redaction of secret-bearing keys."""
from mcp_common.redaction import redact_secrets


def test_redacts_nested_keys():
    data = {
        "health-check": [{"name": "Overlay", "password": "hunter2"}],
        "n": {"PassWD": "x"},
    }
    out = redact_secrets(data)
    assert out["health-check"][0]["password"] == "[REDACTED]"
    assert out["health-check"][0]["name"] == "Overlay"
    assert out["n"]["PassWD"] == "[REDACTED]"


def test_does_not_mutate_input():
    data = {"a": [{"password": "hunter2"}]}
    redact_secrets(data)
    assert data["a"][0]["password"] == "hunter2"


def test_passthrough_scalars_and_none():
    assert redact_secrets(None) is None
    assert redact_secrets(5) == 5
