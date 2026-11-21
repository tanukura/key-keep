"""Deterministic secret redaction utilities for logs, errors, and CLI output."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "[REDACTED]"

# Common generic API key/bearer patterns as a secondary defense-in-depth layer.
_BEARER_TOKEN_RE = re.compile(r"(?i)(\b(?:bearer|basic)\s+)([A-Za-z0-9_\-./+=]{12,})")
_GENERIC_TOKEN_RE = re.compile(
    r"(?i)(\b(?:authorization|x-api-key|token|secret|password)\s*[:=]\s*)"
    r"(['\"]?)(?!\[REDACTED\])([A-Za-z0-9_\-./+=]{12,})\2"
)


def redact_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Scrub exact known secret values and generic auth headers from ``text``."""
    if not text:
        return ""
    scrubbed = text
    # Sort longest-first so shorter prefixes/substrings never partially leave tail characters.
    unique_secrets = sorted(
        {str(s).strip() for s in secrets if s and len(str(s).strip()) >= 4},
        key=len,
        reverse=True,
    )
    for sec in unique_secrets:
        scrubbed = scrubbed.replace(sec, REDACTED)
    scrubbed = _BEARER_TOKEN_RE.sub(rf"\1{REDACTED}", scrubbed)
    scrubbed = _GENERIC_TOKEN_RE.sub(rf"\1\2{REDACTED}\2", scrubbed)
    return scrubbed


def redact_mapping(payload: Mapping[str, Any], secrets: Iterable[str] = ()) -> dict[str, Any]:
    """Return a deep-copied dict with known secret strings scrubbed from string values."""
    sec_list = tuple(secrets)

    def _clean(val: Any) -> Any:
        if isinstance(val, str):
            return redact_text(val, sec_list)
        if isinstance(val, Mapping):
            return {k: _clean(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_clean(v) for v in val]
        if isinstance(val, tuple):
            return [_clean(v) for v in val]
        return val

    return {str(k): _clean(v) for k, v in payload.items()}
