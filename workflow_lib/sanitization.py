#!/usr/bin/env python3
"""Shared sanitization helpers for workflow reporting and artifact scrubbing."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_URL_PATTERN = re.compile(r"https?://[^\s'\"<>)]+")


def sanitize_url(value: str) -> str:
    if not isinstance(value, str) or not value.startswith(("http://", "https://")):
        return value
    parts = urlsplit(value)
    redacted_query = ""
    if parts.query:
        redacted_query = urlencode(
            [(key, "REDACTED") for key, _ in parse_qsl(parts.query, keep_blank_values=True)],
            doseq=True,
        )
    redacted_fragment = "REDACTED" if parts.fragment else ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path, redacted_query, redacted_fragment))


def sanitize_text(value: str) -> str:
    if not isinstance(value, str):
        return value
    value = _URL_PATTERN.sub(lambda match: sanitize_url(match.group(0)), value)
    value = re.sub(
        r"(?im)^((?:set-cookie|cookie|authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-csrf-token|csrf-token)[^:\n]{0,40}:\s*)([^\r\n]+)",
        r"\1REDACTED",
        value,
    )
    value = re.sub(
        r"(?i)([\"']?(?:set-cookie|cookie|authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-csrf-token|csrf-token)[\"']?\s*:\s*[\"'])([^\"']+)([\"'])",
        r"\1REDACTED\3",
        value,
    )
    value = re.sub(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1REDACTED", value)
    value = re.sub(
        r"(?i)\b(access_token|refresh_token|id_token|api_key|apikey|token|secret|session|sessionid)=([^&\s\"'<>;,]+)",
        r"\1=REDACTED",
        value,
    )
    return value
