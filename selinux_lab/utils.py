# SPDX-License-Identifier: MIT
"""Shared helpers — small, side-effect-free utilities used across the package."""

import re
from typing import Final

_IPV4_PATTERN: Final[re.Pattern[str]] = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
# Conservative FQDN matcher: requires a TLD-like suffix, avoids matching
# /etc/passwd-style paths or filenames like "audit.log".
_FQDN_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9./])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:com|net|org|io|local|internal|corp|lan)\b",
    re.IGNORECASE,
)


def redact_text(text: str) -> str:
    """Replace IPv4 addresses, email addresses, and obvious FQDNs with placeholders.

    This is best-effort. Audit logs sometimes embed hostnames in unusual
    fields; reviewers should still scan reports before publishing them.
    """
    text = _IPV4_PATTERN.sub("<redacted-ip>", text)
    text = _EMAIL_PATTERN.sub("<redacted-email>", text)
    text = _FQDN_PATTERN.sub("<redacted-host>", text)
    return text


def truncate(value: str, max_len: int = 80) -> str:
    """Truncate a string to a maximum length, adding an ellipsis if shortened."""
    if max_len <= 0:
        return ""
    if len(value) <= max_len:
        return value
    if max_len <= 3:
        return value[:max_len]
    return value[: max_len - 3] + "..."


def safe_int(value: str | None) -> int | None:
    """Convert a string to int when possible, otherwise return None."""
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None
