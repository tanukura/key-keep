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
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EIN_RE = re.compile(r"\b\d{2}-\d{7}\b")
_CARD_PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_LABELED_BANK_RE = re.compile(
    r"(?i)(\b(?:routing(?:\s+number)?|ach(?:\s+routing)?|wire(?:\s+routing)?|"
    r"account(?:\s+number)?|acct(?:\s*#|\s+no\.?)?|swift(?:/bic)?|bic|iban)\s*[:=#]\s*)"
    r"(['\"]?)(?!\[REDACTED\])([A-Za-z0-9\- ]{4,34})\2"
)


def redact_text(
    text: str,
    secrets: Iterable[str] = (),
    *,
    scrub_financial_patterns: bool = False,
) -> str:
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
    if scrub_financial_patterns:
        scrubbed = _SSN_RE.sub(REDACTED, scrubbed)
        scrubbed = _EIN_RE.sub(REDACTED, scrubbed)
        scrubbed = _LABELED_BANK_RE.sub(rf"\1\2{REDACTED}\2", scrubbed)
        scrubbed = _CARD_PAN_RE.sub(REDACTED, scrubbed)
    return scrubbed


def redact_financial_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Scrub known secrets/PII/bank values plus common SSN/EIN/PAN/routing patterns."""
    return redact_text(text, secrets, scrub_financial_patterns=True)


def redact_mapping(
    payload: Mapping[str, Any],
    secrets: Iterable[str] = (),
    *,
    scrub_financial_patterns: bool = False,
) -> dict[str, Any]:
    """Return a deep-copied dict with known secret strings scrubbed from string values."""
    sec_list = tuple(secrets)

    def _clean(val: Any) -> Any:
        if isinstance(val, str):
            return redact_text(val, sec_list, scrub_financial_patterns=scrub_financial_patterns)
        if isinstance(val, Mapping):
            return {k: _clean(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_clean(v) for v in val]
        if isinstance(val, tuple):
            return [_clean(v) for v in val]
        return val

    return {str(k): _clean(v) for k, v in payload.items()}
