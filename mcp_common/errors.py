"""Sanitized error surfacing for tool functions.

Tool functions log the full exception server-side (with call context) but
must not echo raw internal details — API URL paths, endpoint structure —
back to the caller. ``safe_error`` returns a (message, category) pair safe
to put directly into a tool's JSON response.

Web routes (the admin UI and the report download) follow the same split:

* **Expected errors** the app raises on purpose with a message written for
  the person using it, such as ``ValueError("User 'x' already exists.")`` or
  ``KeyError("User 'x' not found.")``. Show the message with
  :func:`public_message`: it returns the text the error was written with,
  never the exception's type, repr or traceback.
* **Unexpected failures** (a library, the disk, a renderer) whose text can
  carry file paths, hostnames or internals. Log them in full with
  :func:`internal_error` and show the fixed sentence it returns.

Never put ``str(exc)``, ``repr(exc)`` or a traceback in an HTTP response.
"""

from __future__ import annotations

import logging
import re

_PATH_PATTERN = re.compile(r"/[A-Za-z0-9_./-]*/[A-Za-z0-9_-]+")
_IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOSTNAME_PATTERN = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b"
)
_FALLBACK_MESSAGE = "An internal error occurred."


def sanitize_message(text: str) -> str:
    """Strip URL-path-shaped substrings, IPv4 addresses, and dotted hostnames
    (internal endpoint/object hierarchy and host identifiers) from text."""
    if not text:
        return text
    text = _PATH_PATTERN.sub("<path>", text)
    text = _IPV4_PATTERN.sub("<host>", text)
    text = _HOSTNAME_PATTERN.sub("<host>", text)
    return text.strip()


def safe_error(exc: Exception) -> tuple[str, str]:
    """Convert an exception into a caller-safe (message, category_code) pair.

    ValueError (and subclasses, e.g. mcp_common.validation.ValidationError)
    describes bad input the caller supplied — safe to surface close to
    verbatim, still path-scrubbed defensively. Everything else is treated as
    an internal error: scrubbed, and replaced with a generic fallback if
    scrubbing empties it out.
    """
    if isinstance(exc, ValueError):
        message = sanitize_message(str(exc)) or "Invalid input parameter."
        return message, "validation_error"

    message = sanitize_message(str(exc)) or _FALLBACK_MESSAGE
    return message, "internal_error"


DEFAULT_PUBLIC = "The request could not be completed."


def public_message(exc: BaseException, fallback: str = DEFAULT_PUBLIC) -> str:
    """The message an expected, app-raised error was written with.

    Reads the first argument rather than ``str(exc)``: ``str()`` of a
    ``KeyError`` wraps its message in quotes, and neither form should carry
    the exception type. Falls back to ``fallback`` when there is no message.
    """
    msg = exc.args[0] if exc.args else ""
    if isinstance(msg, str) and msg.strip():
        return msg
    return fallback


def internal_error(log: logging.Logger, message: str, exc: BaseException) -> str:
    """Log an unexpected failure in full; return ``message`` for the caller.

    ``message`` is a fixed sentence such as "Report rendering failed"; the
    returned text adds a pointer to the server log. The exception's text and
    traceback go only to ``log``.
    """
    log.error("%s: %s: %s", message, type(exc).__name__, exc, exc_info=exc)
    return f"{message}. Details are in the server log."
