"""Optional Regex SME routing through the application's shared model client."""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from scripts.runtime_config import (
    bound_investigation_timeout, get_ollama_keep_alive,
    get_ollama_request_timeout_sec, regex_sme_configuration,
)


class RegexRoleError(RuntimeError):
    """Fixed provider failure codes suitable for the investigation trail."""


def public_endpoint(endpoint: str) -> str:
    """Role diagnostics contain no URL credentials, query strings or fragments."""
    parts = urlsplit(endpoint)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parts.port:
        host += f":{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


def resolve_regex_role(*, writer_model: str | None = None, check_health: bool = True) -> dict:
    from ollama_client import bounded_generation_options, resolve_thinking_control
    from scripts.config_health import probe_host

    resolution = {"role": "regex_sme", "mode": "invalid", "provider": "ollama",
                  "model": "", "endpoint": "", "healthy": False,
                  "health_result": "misconfigured", "runtime_settings": {}}
    try:
        role = regex_sme_configuration(writer_model=writer_model)
        resolution["mode"] = role["mode"]
        resolution["provider"] = role.get("provider", "ollama")
        resolution["connection_id"] = role.get("connection_id", "")
        endpoint = role["endpoint"].rstrip("/")
        parts = urlsplit(endpoint)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            return resolution
        resolution["endpoint"] = public_endpoint(endpoint)
        if not role["model"] or len(role["model"]) > 512 or any(ord(c) < 32 for c in role["model"]) or (role.get("provider", "ollama") == "ollama" and any(c in role["model"] for c in ('"', "'"))):
            return resolution
        resolution["model"] = role["model"]
    except ValueError:
        return resolution
    # Same physical model, prompt/metrics role stays regex_sme. Inherit the
    # writer's complete shared-client runtime controls rather than role defaults.
    runtime_role = "writer" if role["mode"] == "inherit" else "regex_sme"
    try:
        settings = {"generation_options": bounded_generation_options(runtime_role),
                    "thinking_control": resolve_thinking_control(runtime_role)[0],
                    "timeout": get_ollama_request_timeout_sec(), "keep_alive": get_ollama_keep_alive()}
    except ValueError:
        return resolution
    resolution.update(healthy=None, health_result="unchecked", runtime_settings=settings)
    if check_health:
        try:
            bound_investigation_timeout(4.0)
            if role.get("provider") == "openai_compatible" or role.get("connection_id"):
                from scripts.model_provider_config import resolve_role_assignment
                from scripts.model_provider_transport import discover_connection, qualify_connection
                private = resolve_role_assignment("regex_sme", include_secret=True)
                inventory = discover_connection(private)
                if inventory["status"] != "pass" and role.get("provider") == "openai_compatible":
                    qualification = qualify_connection(private, role["model"], timeout=10.0)
                    resolution.update(healthy=qualification["status"] == "pass",
                                      health_result="synthetic_qualified" if qualification["status"] == "pass" else "unavailable")
                    return resolution
            else:
                inventory = probe_host(endpoint)
            resolution["healthy"] = inventory.get("status") == "pass" and role["model"] in inventory.get("models", [])
            resolution["health_result"] = ("available" if resolution["healthy"] else
                                            "model_missing" if inventory.get("status") == "pass" else "unavailable")
        except Exception:
            # Fixed diagnostics: transport exceptions may contain URLs/secrets.
            resolution.update(healthy=False, health_result="unavailable")
    return resolution


def call_regex_json(resolution: dict, system_prompt: str, user_payload: dict, *, response_schema: dict | None = None) -> dict:
    import httpx
    from ollama_client import call_ollama_json
    if resolution.get("healthy") is not True:
        raise RuntimeError("regex_sme_unavailable: review Configuration Models or choose Use SPL Writer model")
    try:
        return call_ollama_json(model=resolution["model"], host=resolution["endpoint"],
                               system_prompt=system_prompt, user_payload=user_payload,
                               call_role="regex_sme", response_schema=response_schema,
                               raw_text_preview_limit=0, strict_response=True, **resolution["runtime_settings"])
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        reason = ("REGEX_PROVIDER_AUTHENTICATION_FAILED" if status in {401, 403} else
                  "REGEX_PROVIDER_REQUEST_REJECTED" if status in {400, 422} else
                  "REGEX_PROVIDER_UNAVAILABLE")
        raise RegexRoleError(reason) from None
    except httpx.TimeoutException:
        raise RegexRoleError("REGEX_GENERATION_TIMEOUT") from None
    except ValueError as exc:
        from scripts.model_provider_transport import ProviderError
        if isinstance(exc, ProviderError):
            code = str(exc)
            reason = ("REGEX_PROVIDER_AUTHENTICATION_FAILED" if "authentication" in code else
                      "REGEX_GENERATION_TIMEOUT" if "timeout" in code else
                      "REGEX_PROVIDER_UNAVAILABLE" if any(word in code for word in ("unavailable", "connection", "missing", "rate_limited")) else
                      "REGEX_PROVIDER_CAPABILITY_UNSUPPORTED" if "unsupported" in code else "REGEX_RESPONSE_MALFORMED")
            raise RegexRoleError(reason) from None
        raise RegexRoleError("REGEX_RESPONSE_MALFORMED") from None
