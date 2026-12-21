"""Interpret MCP/backend envelope status without inspecting event row fields."""
from __future__ import annotations

from typing import Any


def mcp_backend_failure(envelope: Any) -> dict[str, Any] | None:
    """Find explicit failures in recognized envelopes, never arbitrary result rows.

    Some MCP adapters use a successful JSON-RPC response even when Splunk returns
    HTTP 400. Their structured status is authoritative over human-readable text.
    """
    if not isinstance(envelope, dict):
        return None
    raw_status = envelope.get("status_code")
    status = None
    if isinstance(raw_status, (int, str)) and not isinstance(raw_status, bool):
        try:
            status = int(raw_status)
        except (TypeError, ValueError):
            pass
    if envelope.get("isError") or envelope.get("error") or (status is not None and status >= 400):
        # Retain only bounded diagnostic content, never arbitrary result rows.
        detail = envelope.get("error") or envelope.get("content") or ""
        return bounded_backend_metadata({
            "status_code": status,
            "reason": "backend_http_error" if status is not None and status >= 400 else "mcp_tool_error",
            "error_detail": str(detail),
        })
    messages = envelope.get('messages')
    if isinstance(messages, list):
        for message in messages:
            if (isinstance(message, dict)
                    and str(message.get('type', '')).strip().upper() in {'ERROR', 'FATAL'}):
                # Splunk reports search failures in message envelopes even
                # when JSON-RPC/HTTP succeeds and aggregate rows are present.
                # Only explicit status types are control data; never inspect
                # event rows, arbitrary text or an INFO/WARN message's words.
                return bounded_backend_metadata({'status_code': status,
                    'reason': 'backend_message_error',
                    'error_detail': str(message.get('text', ''))})
    for key in ("structured", "structuredContent", "raw_result", "result"):
        failure = mcp_backend_failure(envelope.get(key))
        if failure is not None:
            return failure
    return None


def bounded_backend_metadata(metadata: Any) -> dict[str, Any]:
    """Copy recognized failure diagnostics, excluding raw envelopes/event rows.

    The same redacted shape is retained at the producer and consuming probe.
    Details are diagnostic evidence; public projection may expose machine fields.
    """
    if not isinstance(metadata, dict):
        return {}
    from scripts.ollama_log_stream import redact_secrets
    import re
    result = {}
    for key in ("status_code", "attempts", "execution_may_have_started"):
        value = metadata.get(key)
        if isinstance(value, (int, bool, type(None))):
            result[key] = value
    for key in ("reason", "tool_name"):
        value = metadata.get(key)
        if isinstance(value, str):
            result[key] = redact_secrets(value)[:100]
    detail = str(metadata.get("error_detail", ""))
    # redact before truncating so a secret crossing the retention limit cannot
    # leave a token fragment. Never copy result/content objects here.
    detail = redact_secrets(detail)
    detail = re.sub(
        r"(?i)((?:password|secret|token|api[_-]?key)\s*[\"']?\s*[=:]\s*)([\"'])(.*?)\2",
        r"\1\2[REDACTED_SECRET]\2", detail,
    )
    detail = re.sub(r"(?i)((?:password|secret)\s*[=:]\s*)([^\s\"']+)", r"\1[REDACTED_SECRET]", detail)
    result["error_detail"] = detail[:4096]
    result["error_detail_truncated"] = bool(metadata.get("error_detail_truncated")) or len(detail) > 4096
    return result
