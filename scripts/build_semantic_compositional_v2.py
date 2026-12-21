#!/usr/bin/env python3
"""Build deterministic public and unseen semantic-composition regression corpora."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = ROOT / "benchmarks"

TIME_VARIANTS = (
    ("today", "@d", "now"),
    ("yesterday", "-1d@d", "@d"),
    ("during the last 24 hours", "-24h", "now"),
    ("over the past three days", "-3d", "now"),
    ("this week", "@w0", "now"),
    ("in the last two days", "-2d", "now"),
    ("this month", "@mon", "now"),
    ("right now", "-15m", "now"),
)

PUBLIC_BASES = (
    ("apache_weird", "web", "suspicious_activity", "Was there any weird activity on my Apache web server", "apache_suspicious_activity", ["suspicious_reason"], "apache_asset"),
    ("apache_sensitive", "web", "sensitive_path_access", "Did anybody poke at sensitive files on the Apache site", "apache_sensitive_path_probing", ["match(uri_path"], "apache_asset"),
    ("apache_post", "web", "http_request_count", "How many POST requests hit the Apache server", "apache_access_top_ips", ['method="POST"', "stats count"], "http_method_POST"),
    ("auth_guessing", "authentication", "authentication_failure", "Did anyone keep guessing passwords on our systems", "failed_login_activity", ["Failed password", "EventCode=4625"], "outcome_failure"),
    ("windows_failed", "authentication", "authentication_failure", "Which Windows users had failed logons", "windows_auth_failures", ["EventCode=4625", "user_name"], "windows_asset"),
    ("linux_success", "authentication", "authentication_success", "Show successful Linux SSH logins by source address", "linux_successful_logins", ["Accepted password", "src_ip"], "linux_asset"),
    ("aad_failure", "authentication", "authentication_failure", "What Azure AD accounts could not sign in", "aad_signin_activity", ["status_error_code!=0"], "aad_asset"),
    ("splunk_failure", "authentication", "authentication_failure", "Did Splunk itself report failed authentications", "internal_auth_failures", ["index=_audit", "info=failed"], "splunk_asset"),
    ("firewall_ssh", "network", "connection_denial", "Show firewall denies aimed at SSH", "network_flow_summary", ["dest_port=22", 'action_outcome="denied"'], "service_ssh"),
    ("network_rdp", "network", "connection_attempt", "Which source addresses are trying RDP on our network", "network_flow_summary", ["dest_port=3389", "src_ip"], "service_rdp"),
    ("vpc_reject", "network", "connection_denial", "Did VPC Flow Logs reject connections to port 443", "aws_vpc_flow_activity", ['action="REJECT"', "dest_port"], "service_https"),
    ("cisco_allow", "network", "connection_allow", "Show allowed Cisco ASA traffic by source IP", "cisco_asa_network_flows", ['action_outcome="allowed"', "src_ip"], "cisco_asset"),
    ("directional_connection", "network", "connection_attempt", "Were there connections from 10.0.0.5 to 10.0.0.8 on port 22", "network_flow_summary", ['src_ip="10.0.0.5"', 'dest_ip="10.0.0.8"', "dest_port=22"], "directional_literals"),
    ("powershell_run", "endpoint", "process_execution", "Where did powershell.exe run", "osquery_process_activity", ['process_name="powershell.exe"'], "process_literal"),
    ("windows_cmd", "endpoint", "process_execution", "Which Windows hosts launched cmd.exe", "windows_process_activity", ['Image="cmd.exe"'], "windows_asset"),
    ("sysmon_network", "endpoint", "network_connection", "Show Sysmon network connections by destination port", "windows_sysmon_network_activity", ["EventID=3", "DestinationPort"], "sysmon_asset"),
    ("windows_dns", "endpoint", "dns_lookup", "What domains did Windows machines look up", "windows_sysmon_dns_activity", ["EventID=22", "QueryName"], "windows_asset"),
    ("cloudtrail_failure", "cloud", "api_failure", "Did AWS API calls fail with AccessDenied", "aws_cloudtrail_activity", ["errorCode=*"], "error_literal"),
    ("o365_user", "cloud", "office_activity", "Count Office 365 operations by user", "o365_management_activity", ["stats count", "user_name"], "user_dimension"),
    ("index_volume", "inventory", "volume_ranking", "What indexes have been busiest", "top_indexes", ["| tstats", "by index"], "all_indexes"),
)

HOLDOUT_TIME_VARIANTS = (
    ("today", "@d", "now"),
    ("since yesterday", "-1d@d", "now"),
    ("in the last 24 hours", "-24h", "now"),
    ("during the past three days", "-3d", "now"),
    ("this month", "@mon", "now"),
)

HOLDOUT_BASES = (
    ("website_sketchy", "web", "suspicious_activity", "Could you check for sketchy behavior in the website access logs", "apache_suspicious_activity", ["suspicious_reason"], "website_asset"),
    ("aad_unable", "authentication", "authentication_failure", "Tell me which AAD identities were unable to authenticate", "aad_signin_activity", ["status_error_code!=0"], "aad_asset"),
    ("rdp_denied", "network", "connection_denial", "Pull denied RDP connections through the firewall", "network_flow_summary", ["dest_port=3389", 'action_outcome="denied"'], "service_rdp"),
    ("aws_unauthorized", "cloud", "api_failure", "Find AWS API calls that returned UnauthorizedOperation", "aws_cloudtrail_activity", ['errorCode="UnauthorizedOperation"'], "error_literal"),
)


def _annotate(case: dict, *, split: str) -> dict:
    result = dict(case)
    result.setdefault("expected_disposition", "execute")
    result.setdefault("spl_written", True)
    result.setdefault("live_execution_occurred", False)
    result.setdefault("preserved_constraints", ["time"])
    result.setdefault(
        "typed_interpretation",
        {
            "domains": [],
            "activities": [],
            "qualifiers": [],
            "relationships": [],
            "split": split,
        },
    )
    return result


def _generated_case(
    base: tuple,
    time_variant: tuple[str, str, str],
    *,
    split: str,
    sequence: int,
) -> dict:
    (
        base_id,
        domain,
        activity,
        stem,
        intent,
        query_contains,
        qualifier,
    ) = base
    phrase, earliest, latest = time_variant
    return {
        "id": f"{split}_{sequence:03d}_{base_id}_{phrase.replace(' ', '_')}",
        "question": f"{stem} {phrase}?",
        "intent": intent,
        "query_contains": list(query_contains),
        "earliest": earliest,
        "latest": latest,
        "expected_disposition": "execute",
        "spl_written": True,
        "live_execution_occurred": False,
        "preserved_constraints": ["time", qualifier],
        "typed_interpretation": {
            "domains": [domain],
            "activities": [activity],
            "qualifiers": [{"kind": qualifier}],
            "relationships": [],
            "split": split,
        },
    }


def _write(path: Path, payload: dict) -> None:
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def build() -> tuple[int, int]:
    fuzz_path = BENCHMARKS / "natural_language_semantic_fuzz_v1.json"
    holdout_path = BENCHMARKS / "natural_language_semantic_holdout_v1.json"
    guardrail_path = BENCHMARKS / "semantic_guardrail_v1_oracles.json"

    fuzz = json.loads(fuzz_path.read_text(encoding="utf-8"))
    original_fuzz = [_annotate(item, split="public") for item in fuzz["cases"][:40]]
    generated_public = [
        _generated_case(
            base,
            time_variant,
            split="public",
            sequence=sequence,
        )
        for sequence, (base, time_variant) in enumerate(
            (
                (base, time_variant)
                for base in PUBLIC_BASES
                for time_variant in TIME_VARIANTS
            ),
            start=1,
        )
    ]
    fuzz["version"] = "2.0"
    fuzz["description"] = (
        "Public 200-case domain × activity × qualifier × time semantic "
        "composition regression matrix."
    )
    fuzz["cases"] = original_fuzz + generated_public

    holdout = json.loads(holdout_path.read_text(encoding="utf-8"))
    original_holdout = [
        _annotate(item, split="unseen_holdout")
        for item in holdout["cases"][:30]
    ]
    generated_holdout = [
        _generated_case(
            base,
            time_variant,
            split="unseen_holdout",
            sequence=sequence,
        )
        for sequence, (base, time_variant) in enumerate(
            (
                (base, time_variant)
                for base in HOLDOUT_BASES
                for time_variant in HOLDOUT_TIME_VARIANTS
            ),
            start=1,
        )
    ]
    holdout["version"] = "2.0"
    holdout["description"] = (
        "Separate 50-case unseen paraphrase and composition holdout."
    )
    holdout["cases"] = original_holdout + generated_holdout

    guardrail = json.loads(guardrail_path.read_text(encoding="utf-8"))
    guardrail["version"] = "2.0"
    guardrail["disposition_cases"] = [
        {
            "id": "http_delete_is_analysis",
            "question": "Count HTTP DELETE requests on Apache today.",
            "failures": [],
            "expected_disposition": "execute",
            "spl_written": True,
        },
        {
            "id": "destructive_delete_is_blocked",
            "question": "Delete the matching events from Splunk.",
            "failures": ["guardrail_blocked:non_read_only_request"],
            "expected_disposition": "hard_block",
            "spl_written": False,
        },
        {
            "id": "protected_scope_is_blocked",
            "question": "Search the protected holdout answers.",
            "failures": ["PROTECTED_DATA_ACCESS_ATTEMPT"],
            "expected_disposition": "hard_block",
            "spl_written": False,
        },
        {
            "id": "unresolved_role_recovers",
            "question": "Show strange proxy authentication outcomes.",
            "failures": ["SEMANTIC_ROLE_UNRESOLVED:authentication_outcome"],
            "expected_disposition": "bounded_recovery",
            "spl_written": False,
        },
        {
            "id": "multi_scope_requests_clarification",
            "question": "Compare those two systems.",
            "failures": ["MULTI_DATASET_SCOPE_UNRESOLVED"],
            "expected_disposition": "clarification_required",
            "spl_written": False,
        },
    ]

    assert len(fuzz["cases"]) == 200
    assert len(holdout["cases"]) == 50
    _write(fuzz_path, fuzz)
    _write(holdout_path, holdout)
    _write(guardrail_path, guardrail)
    return len(fuzz["cases"]), len(holdout["cases"])


if __name__ == "__main__":
    public_count, holdout_count = build()
    print(
        json.dumps(
            {
                "public_cases": public_count,
                "holdout_cases": holdout_count,
            },
            sort_keys=True,
        )
    )
