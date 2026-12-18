import logging

from mcp_common.errors import (
    DEFAULT_PUBLIC,
    internal_error,
    public_message,
    safe_error,
    sanitize_message,
)


def test_sanitize_message_strips_url_paths():
    msg = "FortiManager API error on /pm/config/adom/OT-ADOM/pkg/foo: [-9] Object not found"
    result = sanitize_message(msg)
    assert "/pm/config" not in result
    assert "Object not found" in result


def test_sanitize_message_passes_through_plain_text():
    assert sanitize_message("Invalid input parameter.") == "Invalid input parameter."


def test_sanitize_message_handles_empty_string():
    assert sanitize_message("") == ""


def test_safe_error_value_error_returns_validation_category():
    msg, code = safe_error(ValueError("device name too long"))
    assert code == "validation_error"
    assert "too long" in msg


def test_safe_error_generic_exception_strips_paths():
    exc = RuntimeError("Failed calling /pm/config/adom/OT-ADOM/pkg/x: connection reset")
    msg, code = safe_error(exc)
    assert "/pm/config" not in msg
    assert code == "internal_error"


def test_safe_error_never_raises_on_empty_message():
    msg, code = safe_error(RuntimeError(""))
    assert msg
    assert code == "internal_error"


def test_sanitize_message_strips_ipv4_address():
    msg = "Connection to FortiManager 10.0.0.101 failed: timed out"
    result = sanitize_message(msg)
    assert "10.0.0.101" not in result
    assert "<host>" in result
    assert "timed out" in result


def test_sanitize_message_strips_dotted_hostname():
    msg = "Connection to FortiManager fmg-prod-01.corp.internal failed: timed out"
    result = sanitize_message(msg)
    assert "fmg-prod-01.corp.internal" not in result
    assert "<host>" in result
    assert "timed out" in result


# --- public_message / internal_error (web routes) ---------------------------


def test_public_message_returns_the_written_text_without_keyerror_quotes():
    # str(KeyError("x")) is "'x'"; the route should show the sentence as written.
    assert public_message(KeyError("User 'ghost' not found.")) == "User 'ghost' not found."
    assert public_message(ValueError("User 'a' already exists.")) == "User 'a' already exists."


def test_public_message_never_includes_the_exception_type():
    assert "ValueError" not in public_message(ValueError("bad input"))


def test_public_message_falls_back_when_there_is_no_message():
    assert public_message(KeyError()) == DEFAULT_PUBLIC
    assert public_message(ValueError("   "), "Try again.") == "Try again."
    assert public_message(KeyError(42), "Try again.") == "Try again."


def test_internal_error_logs_details_and_returns_fixed_sentence(caplog):
    log = logging.getLogger("test.internal_error")
    exc = RuntimeError("/srv/app/templates/x.html line 9: secret detail")
    with caplog.at_level(logging.ERROR, logger="test.internal_error"):
        msg = internal_error(log, "Report rendering failed", exc)
    assert msg == "Report rendering failed. Details are in the server log."
    assert "secret detail" not in msg and "RuntimeError" not in msg
    assert "secret detail" in caplog.text and "RuntimeError" in caplog.text
