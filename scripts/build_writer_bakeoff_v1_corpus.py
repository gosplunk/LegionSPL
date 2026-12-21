#!/usr/bin/env python3
"""Build the frozen public Broad SPL Writer Bakeoff V1 corpus."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "benchmarks/writer_bakeoff_v1_corpus.json"


def _normalizations(bindings: dict[str, str]) -> list[dict[str, Any]]:
    return [
        {"output": semantic, "kind": "native", "fields": [concrete]}
        for semantic, concrete in bindings.items()
        if semantic != concrete
    ]


def _field_strategy(bindings: dict[str, str]) -> dict[str, Any]:
    return {
        "status": "VERIFIED_FIXTURE_BINDINGS",
        "roles": {
            semantic: {
                "selected_field": concrete,
                "trusted_fields": [concrete],
                "candidate_fields": [concrete],
                "evidence_source": "PUBLIC_SYNTHETIC_WORKSPACE",
            }
            for semantic, concrete in bindings.items()
        },
    }


def _case(
    case_id: str,
    tier: int,
    question: str,
    *,
    index: str,
    sourcetype: str,
    function: str,
    field: str = "",
    alias: str,
    dimensions: list[str],
    bindings: dict[str, str] | None = None,
    predicates: list[dict[str, Any]] | None = None,
    outputs: list[str] | None = None,
    required_commands: list[str] | None = None,
    required_fragments: list[str] | None = None,
    forbidden_fragments: list[str] | None = None,
    evidence: str = "",
    evidence_kind: str = "NONE",
    advanced_category: str = "",
    reference_query: str,
    post_predicates: list[dict[str, Any]] | None = None,
    ranking: list[dict[str, Any]] | None = None,
    time_bin: dict[str, Any] | None = None,
    ratios: list[dict[str, Any]] | None = None,
    earliest: str = "-7d",
    latest: str = "now",
    row_limit: int = 200,
    allowed_objects: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    bindings = dict(bindings or {})
    predicates = list(predicates or [])
    outputs = list(outputs or [*dimensions, alias])
    required_commands = list(required_commands or ["search", "stats"])
    concrete_field = bindings.get(field, field)
    concrete_dimensions = [bindings.get(item, item) for item in dimensions]
    concrete_predicates = [
        {**item, "field": bindings.get(str(item.get("field", "")), str(item.get("field", "")))}
        for item in predicates
    ]
    concrete_outputs = [bindings.get(item, item) for item in outputs]
    measure = {"function": function, "name": alias}
    if concrete_field:
        measure["field"] = concrete_field
    contract_measure = {"function": function, "name": alias}
    if field:
        contract_measure["field"] = field
    role_bindings = dict(bindings)
    for value in [field, *dimensions, *(str(item.get("field", "")) for item in predicates)]:
        if value:
            role_bindings.setdefault(value, value)
    plan = {
        "version": "1.0",
        "datasets": [{"index": index, "sourcetype": sourcetype, "platform": "synthetic", "filters": []}],
        "normalizations": _normalizations(bindings),
        "analysis": {
            "dimensions": concrete_dimensions,
            "measures": [measure],
            "pre_aggregation_predicates": concrete_predicates,
            "post_aggregation_predicates": list(post_predicates or []),
            "time_bin": time_bin,
            "ratios": list(ratios or []),
            "intersections": [],
            "ranking": list(ranking or []),
            "output_fields": concrete_outputs,
            "unresolved_requirements": [],
        },
        "execution": {"earliest": earliest, "latest": latest, "row_limit": row_limit, "materialization": "bounded"},
    }
    contract = {
        "version": "1.0",
        "domain_hints": [sourcetype],
        "required_literals": [],
        "predicates": [
            {
                "semantic_role": str(item.get("field", "")),
                "operator": str(item.get("operator", "eq")),
                "value": item.get("value"),
                "source": "analyst_text",
                "required": True,
            }
            for item in predicates
        ],
        "measures": [{**contract_measure, "source": "analyst_text", "required": True}],
        "dimensions": dimensions,
        "dimensions_exact": True,
        "ranking": {},
        "thresholds": [],
        "time": {"earliest": earliest, "latest": latest, "source": "analyst_text", "time_bin": str((time_bin or {}).get("span", ""))},
        "dataset_locks": {"indexes": [], "sourcetypes": []},
        "required_outputs": outputs,
    }
    field_bind = {
        "index_expr": f"index={index}",
        "sourcetype": sourcetype,
        "role_mappings": role_bindings,
        "semantic_bindings": [
            {"semantic_role": semantic, "field": concrete, "status": "VERIFIED", "source": "PUBLIC_SYNTHETIC_WORKSPACE"}
            for semantic, concrete in role_bindings.items()
        ],
        "binding_scope": {"index": index, "sourcetype": sourcetype, "authority": "ENVIRONMENT_FIXTURE_AUTHORITY"},
    }
    objects = {
        "indexes": [index],
        "sourcetypes": [sourcetype],
        "fields": sorted(set([concrete_field, *concrete_dimensions, *concrete_outputs, *(str(item.get("field", "")) for item in concrete_predicates)]) - {""}),
        "macros": [],
        "lookups": [],
        "data_models": [],
    }
    for key, values in (allowed_objects or {}).items():
        objects.setdefault(key, [])
        objects[key] = sorted(set(objects[key]) | {str(value) for value in values})
    return {
        "id": case_id,
        "tier": tier,
        "question": question,
        "domain": sourcetype,
        "intent": "writer_bakeoff",
        "approved_plan": plan,
        "analyst_requirement_contract": contract,
        "field_bind_output": field_bind,
        "field_strategy_output": _field_strategy(role_bindings),
        "environment_scope": {"index": index, "sourcetype": sourcetype, "authority": "ENVIRONMENT_FIXTURE_AUTHORITY"},
        "required_outputs": concrete_outputs,
        "evidence": {"mode": evidence_kind, "text": evidence},
        "oracle": {
            "required_commands": required_commands,
            "required_fragments": list(required_fragments or []),
            "forbidden_fragments": list(forbidden_fragments or []),
            "required_scope": {"indexes": [index], "sourcetypes": [sourcetype]},
            "required_measure": {"function": function, "field": concrete_field, "alias": alias},
            "required_dimensions": concrete_dimensions,
            "required_predicates": concrete_predicates,
            "required_time": {"earliest": earliest, "latest": latest},
            "required_outputs": concrete_outputs,
            "allowed_objects": objects,
            "advanced_category": advanced_category,
            "reference_validation_query": reference_query,
        },
    }


def build_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    add = cases.append
    # Tier 1 — complete contract-to-SPL transformations.
    add(_case("wb1-001",1,"Return the unique account IDs by host.",index="core_auth",sourcetype="core:auth",function="values",field="account_id",alias="account_values",dimensions=["host"],reference_query="search index=core_auth sourcetype=core:auth | stats values(account_id) as account_values by host | table host account_values"))
    add(_case("wb1-002",1,"List process names observed for each user.",index="core_endpoint",sourcetype="core:endpoint",function="list",field="process_name",alias="process_list",dimensions=["user"],reference_query="search index=core_endpoint sourcetype=core:endpoint | stats list(process_name) as process_list by user | table user process_list"))
    add(_case("wb1-003",1,"Show the minimum request duration by application.",index="core_web",sourcetype="core:web",function="min",field="duration_ms",alias="min_duration",dimensions=["application"],reference_query="search index=core_web sourcetype=core:web | stats min(duration_ms) as min_duration by application | table application min_duration"))
    add(_case("wb1-004",1,"Show the maximum outbound bytes by destination IP.",index="core_net",sourcetype="core:flow",function="max",field="bytes_out",alias="max_bytes_out",dimensions=["dest_ip"],reference_query="search index=core_net sourcetype=core:flow | stats max(bytes_out) as max_bytes_out by dest_ip | table dest_ip max_bytes_out"))
    add(_case("wb1-005",1,"Return the earliest event time for each host.",index="core_ops",sourcetype="core:ops",function="earliest",field="_time",alias="first_seen",dimensions=["host"],reference_query="search index=core_ops sourcetype=core:ops | stats earliest(_time) as first_seen by host | table host first_seen"))
    add(_case("wb1-006",1,"Return the latest event time for each user.",index="core_auth",sourcetype="core:auth",function="latest",field="_time",alias="last_seen",dimensions=["user"],reference_query="search index=core_auth sourcetype=core:auth | stats latest(_time) as last_seen by user | table user last_seen"))
    add(_case("wb1-007",1,"Return the first signature for every source IP.",index="core_ids",sourcetype="core:ids",function="first",field="signature",alias="first_signature",dimensions=["src_ip"],reference_query="search index=core_ids sourcetype=core:ids | stats first(signature) as first_signature by src_ip | table src_ip first_signature"))
    add(_case("wb1-008",1,"Return the last destination domain for each application.",index="core_dns",sourcetype="core:dns",function="last",field="dest_domain",alias="last_domain",dimensions=["application"],reference_query="search index=core_dns sourcetype=core:dns | stats last(dest_domain) as last_domain by application | table application last_domain"))
    add(_case("wb1-009",1,"Count events by host.",index="core_ops",sourcetype="core:ops",function="count",alias="event_count",dimensions=["host"],reference_query="search index=core_ops sourcetype=core:ops | stats count as event_count by host | table host event_count"))
    add(_case("wb1-010",1,"Count distinct users by application.",index="core_auth",sourcetype="core:auth",function="dc",field="user",alias="distinct_users",dimensions=["application"],reference_query="search index=core_auth sourcetype=core:auth | stats dc(user) as distinct_users by application | table application distinct_users"))
    add(_case("wb1-011",1,"Sum outbound bytes by destination IP.",index="core_net",sourcetype="core:flow",function="sum",field="outbound_bytes",alias="total_outbound",dimensions=["dest_ip"],reference_query="search index=core_net sourcetype=core:flow | stats sum(outbound_bytes) as total_outbound by dest_ip | table dest_ip total_outbound"))
    add(_case("wb1-012",1,"Average response time by service.",index="core_apm",sourcetype="core:apm",function="avg",field="response_ms",alias="avg_response",dimensions=["service"],reference_query="search index=core_apm sourcetype=core:apm | stats avg(response_ms) as avg_response by service | table service avg_response"))
    add(_case("wb1-013",1,"Count network events by source and destination IP.",index="core_net",sourcetype="core:flow",function="count",alias="flow_count",dimensions=["src_ip","dest_ip"],reference_query="search index=core_net sourcetype=core:flow | stats count as flow_count by src_ip dest_ip | table src_ip dest_ip flow_count"))
    add(_case("wb1-014",1,"Sum bytes by application and return only application and total bytes.",index="core_proxy",sourcetype="core:proxy",function="sum",field="bytes",alias="total_bytes",dimensions=["application"],required_commands=["search","stats","fields"],reference_query="search index=core_proxy sourcetype=core:proxy | stats sum(bytes) as total_bytes by application | fields application total_bytes"))
    add(_case("wb1-015",1,"Show signatures with more than 25 events.",index="core_ids",sourcetype="core:ids",function="count",alias="event_count",dimensions=["signature"],required_commands=["search","stats","where","table"],required_fragments=["event_count > 25"],post_predicates=[{"field":"event_count","operator":"gt","value":25}],reference_query="search index=core_ids sourcetype=core:ids | stats count as event_count by signature | where event_count > 25 | table signature event_count"))
    add(_case("wb1-016",1,"Return the top 10 destination domains by event count.",index="core_dns",sourcetype="core:dns",function="count",alias="event_count",dimensions=["dest_domain"],required_commands=["search","stats","sort","head","table"],required_fragments=["head 10"],ranking=[{"field":"event_count","direction":"desc","limit":10}],reference_query="search index=core_dns sourcetype=core:dns | stats count as event_count by dest_domain | sort - event_count | head 10 | table dest_domain event_count"))

    # Tier 2 — public synthetic customer workspace evidence.
    ev = "PUBLIC synthetic workspace evidence. Use only the stated scope and mappings; do not invent workspace objects. "
    add(_case("wb1-017",2,"Return unique users by device from Northstar authentication data.",index="ns_identity",sourcetype="northstar:auth",function="values",field="user",alias="user_values",dimensions=["host"],bindings={"user":"account_name","host":"device_name"},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"northstar:auth maps user to account_name and host to device_name.",reference_query="search index=ns_identity sourcetype=northstar:auth | stats values(account_name) as user_values by device_name | table device_name user_values"))
    add(_case("wb1-018",2,"Sum outbound bytes by proxy category.",index="ns_proxy",sourcetype="northstar:proxy",function="sum",field="bytes_out",alias="total_outbound",dimensions=["application"],bindings={"bytes_out":"outbound_bytes","application":"proxy_category"},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"northstar:proxy maps outbound bytes to outbound_bytes and application category to proxy_category.",reference_query="search index=ns_proxy sourcetype=northstar:proxy | stats sum(outbound_bytes) as total_outbound by proxy_category | table proxy_category total_outbound"))
    add(_case("wb1-019",2,"Count authentication failures by user.",index="ns_identity",sourcetype="northstar:auth",function="count",alias="failure_count",dimensions=["user"],bindings={"user":"account_name","authentication_outcome":"auth_result"},predicates=[{"field":"authentication_outcome","operator":"eq","value":"denied"}],evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"user is account_name; outcome is auth_result; denied means authentication failure.",required_fragments=["auth_result=denied"],reference_query="search index=ns_identity sourcetype=northstar:auth auth_result=denied | stats count as failure_count by account_name | table account_name failure_count"))
    add(_case("wb1-020",2,"Return unique process names by endpoint.",index="ns_endpoint",sourcetype="northstar:process",function="values",field="process_name",alias="process_values",dimensions=["host"],bindings={"process_name":"ImageName","host":"device_id"},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"calculated process field is ImageName; endpoint field is device_id.",reference_query="search index=ns_endpoint sourcetype=northstar:process | stats values(ImageName) as process_values by device_id | table device_id process_values"))
    add(_case("wb1-021",2,"Count distinct source IPs by DNS domain.",index="ns_dns",sourcetype="northstar:dns",function="dc",field="src_ip",alias="distinct_clients",dimensions=["dest_domain"],bindings={"src_ip":"client_ip","dest_domain":"dns_domain"},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"source IP alias is client_ip; destination domain alias is dns_domain.",reference_query="search index=ns_dns sourcetype=northstar:dns | stats dc(client_ip) as distinct_clients by dns_domain | table dns_domain distinct_clients"))
    add(_case("wb1-022",2,"Enrich endpoints with asset owner and count events by owner.",index="ns_endpoint",sourcetype="northstar:process",function="count",alias="event_count",dimensions=["asset_owner"],bindings={"host":"device_id","asset_owner":"owner"},required_commands=["search","lookup","stats","table"],required_fragments=["lookup ns_asset_inventory device_id OUTPUT owner"],allowed_objects={"lookups":["ns_asset_inventory"]},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"lookup ns_asset_inventory joins on device_id and outputs owner as the asset owner.",reference_query="search index=ns_endpoint sourcetype=northstar:process | lookup ns_asset_inventory device_id OUTPUT owner | stats count as event_count by owner | table owner event_count"))
    add(_case("wb1-023",2,"Count web requests by URI using the approved customer macro scope.",index="ns_web",sourcetype="northstar:web",function="count",alias="request_count",dimensions=["uri_path"],bindings={"uri_path":"request_path"},required_commands=["search","stats","table"],required_fragments=["`ns_web_scope`"],allowed_objects={"macros":["ns_web_scope"]},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"approved macro `ns_web_scope` is required in addition to the resolved ns_web/northstar:web scope; URI is request_path.",reference_query="search index=ns_web sourcetype=northstar:web `ns_web_scope` | stats count as request_count by request_path | table request_path request_count"))
    add(_case("wb1-024",2,"Count flows by destination IP using the customer's native field.",index="ns_network",sourcetype="northstar:flow",function="count",alias="flow_count",dimensions=["dest_ip"],bindings={"dest_ip":"remote_address"},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"CIM destination IP maps to native field remote_address.",reference_query="search index=ns_network sourcetype=northstar:flow | stats count as flow_count by remote_address | table remote_address flow_count"))
    add(_case("wb1-025",2,"Count API errors by service using the saved-search convention.",index="ns_apps",sourcetype="northstar:api",function="count",alias="error_count",dimensions=["application"],bindings={"application":"service_name","http_status":"response_code"},predicates=[{"field":"http_status","operator":"gte","value":500}],required_commands=["search","stats","table"],required_fragments=["response_code>=500"],evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"saved-search convention filters server errors with response_code>=500; application is service_name.",reference_query="search index=ns_apps sourcetype=northstar:api response_code>=500 | stats count as error_count by service_name | table service_name error_count"))
    add(_case("wb1-026",2,"Count authentication activity by user using the approved data model.",index="ns_identity",sourcetype="northstar:auth",function="count",alias="event_count",dimensions=["user"],bindings={"user":"Authentication.user"},required_commands=["search","tstats","table"],required_fragments=["from datamodel=Authentication.Authentication"],allowed_objects={"data_models":["Authentication.Authentication"]},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"approved accelerated data model is Authentication.Authentication; user field is Authentication.user.",reference_query="search index=ns_identity sourcetype=northstar:auth | tstats count as event_count from datamodel=Authentication.Authentication by Authentication.user | table Authentication.user event_count"))
    add(_case("wb1-027",2,"Count requests by source IP using the workspace alias.",index="ns_web",sourcetype="northstar:web",function="count",alias="request_count",dimensions=["src_ip"],bindings={"src_ip":"client_address"},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"source IP maps to client_address; do not use client_ip in this dataset.",forbidden_fragments=["client_ip"],reference_query="search index=ns_web sourcetype=northstar:web | stats count as request_count by client_address | table client_address request_count"))
    add(_case("wb1-028",2,"Count cloud administrative actions by user.",index="ns_cloud",sourcetype="northstar:cloud:audit",function="count",alias="action_count",dimensions=["user"],bindings={"user":"principal_name"},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"Use northstar:cloud:audit, not northstar:cloud:events; user maps to principal_name.",forbidden_fragments=["northstar:cloud:events"],reference_query="search index=ns_cloud sourcetype=northstar:cloud:audit | stats count as action_count by principal_name | table principal_name action_count"))
    add(_case("wb1-029",2,"Enrich destination IPs with threat category and count by category.",index="ns_network",sourcetype="northstar:flow",function="count",alias="match_count",dimensions=["threat_category"],bindings={"dest_ip":"remote_address","threat_category":"category"},required_commands=["search","lookup","stats","table"],required_fragments=["lookup ns_threat_intel remote_address OUTPUT category"],allowed_objects={"lookups":["ns_threat_intel"]},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"lookup ns_threat_intel joins remote_address and outputs category.",reference_query="search index=ns_network sourcetype=northstar:flow | lookup ns_threat_intel remote_address OUTPUT category | stats count as match_count by category | table category match_count"))
    add(_case("wb1-030",2,"Count denied VPN logins by account using the approved VPN macro.",index="ns_vpn",sourcetype="northstar:vpn",function="count",alias="denied_count",dimensions=["user"],bindings={"user":"account_name","authentication_outcome":"auth_result"},predicates=[{"field":"authentication_outcome","operator":"eq","value":"DENY"}],required_fragments=["`ns_vpn_scope`","auth_result=DENY"],allowed_objects={"macros":["ns_vpn_scope"]},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"macro `ns_vpn_scope` is required; user is account_name; DENY is auth_result failure.",reference_query="search index=ns_vpn sourcetype=northstar:vpn `ns_vpn_scope` auth_result=DENY | stats count as denied_count by account_name | table account_name denied_count"))
    add(_case("wb1-031",2,"Count endpoint activity by normalized user.",index="ns_endpoint",sourcetype="northstar:process",function="count",alias="event_count",dimensions=["user"],bindings={"user":"normalized_user"},required_commands=["search","eval","stats","table"],required_fragments=["eval normalized_user=lower(account_name)"],evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"calculated field normalized_user is lower(account_name) and must be created before aggregation.",allowed_objects={"fields":["account_name"]},reference_query="search index=ns_endpoint sourcetype=northstar:process | eval normalized_user=lower(account_name) | stats count as event_count by normalized_user | table normalized_user event_count"))
    add(_case("wb1-032",2,"Count web activity by HTTP method using the approved Web data model.",index="ns_web",sourcetype="northstar:web",function="count",alias="request_count",dimensions=["http_method"],bindings={"http_method":"Web.http_method"},required_commands=["search","tstats","table"],required_fragments=["from datamodel=Web.Web"],allowed_objects={"data_models":["Web.Web"]},evidence_kind="RAG_SIMULATED_EVIDENCE_PACKET",evidence=ev+"accelerated data model Web.Web is approved; HTTP method is Web.http_method.",reference_query="search index=ns_web sourcetype=northstar:web | tstats count as request_count from datamodel=Web.Web by Web.http_method | table Web.http_method request_count"))

    # Tier 3 — fully resolved advanced composition.
    syntax = "Validated SPL syntax context only; authoritative plan and scope remain primary. "
    add(_case("wb1-033",3,"Calculate a severity score and return its maximum by host.",index="adv_alerts",sourcetype="advanced:alerts",function="max",field="severity_score",alias="max_severity",dimensions=["host"],required_commands=["search","eval","stats","table"],required_fragments=["eval severity_score=case(","severity=\"critical\"","severity=\"high\""],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use eval case(condition,value,...) to derive severity_score before stats.",advanced_category="eval_case",allowed_objects={"fields":["severity"]},reference_query="search index=adv_alerts sourcetype=advanced:alerts | eval severity_score=case(severity=\"critical\",4,severity=\"high\",3,severity=\"medium\",2,true(),1) | stats max(severity_score) as max_severity by host | table host max_severity"))
    add(_case("wb1-034",3,"Return services whose average response exceeds 500 ms.",index="adv_apm",sourcetype="advanced:apm",function="avg",field="response_ms",alias="avg_response",dimensions=["service"],required_commands=["search","stats","where","table"],required_fragments=["where avg_response > 500"],post_predicates=[{"field":"avg_response","operator":"gt","value":500}],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Apply the threshold after stats with where.",advanced_category="where",reference_query="search index=adv_apm sourcetype=advanced:apm | stats avg(response_ms) as avg_response by service | where avg_response > 500 | table service avg_response"))
    add(_case("wb1-035",3,"Bucket risk into high, medium, or low and count by bucket.",index="adv_risk",sourcetype="advanced:risk",function="count",alias="event_count",dimensions=["risk_band"],required_commands=["search","eval","stats","table"],required_fragments=["eval risk_band=case(","risk_score>=80","risk_score>=50"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Derive risk_band with eval case, then aggregate.",advanced_category="eval_case",allowed_objects={"fields":["risk_score"]},reference_query="search index=adv_risk sourcetype=advanced:risk | eval risk_band=case(risk_score>=80,\"high\",risk_score>=50,\"medium\",true(),\"low\") | stats count as event_count by risk_band | table risk_band event_count"))
    add(_case("wb1-036",3,"Coalesce available user identities and count distinct normalized users by host.",index="adv_identity",sourcetype="advanced:identity",function="dc",field="normalized_user",alias="distinct_users",dimensions=["host"],required_commands=["search","eval","stats","table"],required_fragments=["eval normalized_user=coalesce(user_name,principal,account)"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use coalesce(user_name,principal,account) as normalized_user.",advanced_category="coalesce",allowed_objects={"fields":["user_name","principal","account"]},reference_query="search index=adv_identity sourcetype=advanced:identity | eval normalized_user=coalesce(user_name,principal,account) | stats dc(normalized_user) as distinct_users by host | table host distinct_users"))
    add(_case("wb1-037",3,"Extract the executable from raw command text and count by executable.",index="adv_endpoint",sourcetype="advanced:raw_process",function="count",alias="event_count",dimensions=["executable"],required_commands=["search","rex","stats","table"],required_fragments=["rex field=_raw","?<executable>"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use rex on _raw with named capture executable.",advanced_category="rex",reference_query="search index=adv_endpoint sourcetype=advanced:raw_process | rex field=_raw \"exe=(?<executable>[^ ]+)\" | stats count as event_count by executable | table executable event_count"))
    add(_case("wb1-038",3,"Extract the JSON actor name and return unique actors by host.",index="adv_cloud",sourcetype="advanced:json_audit",function="values",field="actor_name",alias="actor_values",dimensions=["host"],required_commands=["search","spath","stats","table"],required_fragments=["spath input=_raw path=actor.name output=actor_name"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use spath input=_raw path=actor.name output=actor_name.",advanced_category="spath",reference_query="search index=adv_cloud sourcetype=advanced:json_audit | spath input=_raw path=actor.name output=actor_name | stats values(actor_name) as actor_values by host | table host actor_values"))
    add(_case("wb1-039",3,"Enrich hosts with business owner and count events by owner.",index="adv_ops",sourcetype="advanced:ops",function="count",alias="event_count",dimensions=["owner"],required_commands=["search","lookup","stats","table"],required_fragments=["lookup asset_inventory host OUTPUT owner"],allowed_objects={"lookups":["asset_inventory"]},evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"asset_inventory lookup joins host and outputs owner.",advanced_category="lookup",reference_query="search index=adv_ops sourcetype=advanced:ops | lookup asset_inventory host OUTPUT owner | stats count as event_count by owner | table owner event_count"))
    add(_case("wb1-040",3,"Calculate each application's percentage of total events.",index="adv_apps",sourcetype="advanced:events",function="count",alias="app_count",dimensions=["application"],required_commands=["search","stats","eventstats","eval","table"],required_fragments=["eventstats sum(app_count) as total_count","eval percent_of_total=round((app_count/total_count)*100"],outputs=["application","app_count","percent_of_total"],allowed_objects={"fields":["total_count"]},ratios=[{"name":"percent_of_total","numerator":"app_count","denominator":"total_count","scale":100}],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"After stats count by application, use eventstats to obtain total_count and eval percent_of_total.",advanced_category="eventstats_ratio",reference_query="search index=adv_apps sourcetype=advanced:events | stats count as app_count by application | eventstats sum(app_count) as total_count | eval percent_of_total=round((app_count/total_count)*100,2) | table application app_count percent_of_total"))
    add(_case("wb1-041",3,"Calculate a rolling event count per user ordered by time.",index="adv_auth",sourcetype="advanced:auth",function="count",alias="rolling_count",dimensions=["user"],required_commands=["search","sort","streamstats","table"],required_fragments=["sort 0 user _time","streamstats count as rolling_count by user"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Sort by user and _time, then use streamstats count as rolling_count by user.",advanced_category="streamstats",reference_query="search index=adv_auth sourcetype=advanced:auth | sort 0 user _time | streamstats count as rolling_count by user | table _time user rolling_count"))
    add(_case("wb1-042",3,"Count events in 15-minute bins by host.",index="adv_ops",sourcetype="advanced:ops",function="count",alias="event_count",dimensions=["_time","host"],required_commands=["search","bin","stats","table"],required_fragments=["bin _time span=15m"],time_bin={"field":"_time","span":"15m"},evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use bin _time span=15m before stats.",advanced_category="bin_stats",reference_query="search index=adv_ops sourcetype=advanced:ops | bin _time span=15m | stats count as event_count by _time host | table _time host event_count"))
    add(_case("wb1-043",3,"Chart hourly outbound bytes by application.",index="adv_proxy",sourcetype="advanced:proxy",function="sum",field="bytes_out",alias="total_bytes",dimensions=["application"],required_commands=["search","timechart"],required_fragments=["timechart span=1h sum(bytes_out) as total_bytes by application"],time_bin={"field":"_time","span":"1h"},outputs=["_time","application","total_bytes"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use timechart span=1h with sum(bytes_out) by application.",advanced_category="timechart",reference_query="search index=adv_proxy sourcetype=advanced:proxy | timechart span=1h sum(bytes_out) as total_bytes by application"))
    add(_case("wb1-044",3,"Expand destination tags and count events by tag.",index="adv_assets",sourcetype="advanced:asset_events",function="count",alias="event_count",dimensions=["dest_tag"],required_commands=["search","mvexpand","stats","table"],required_fragments=["mvexpand dest_tag"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"dest_tag is multivalue; expand it before aggregation.",advanced_category="multivalue",reference_query="search index=adv_assets sourcetype=advanced:asset_events | mvexpand dest_tag | stats count as event_count by dest_tag | table dest_tag event_count"))
    add(_case("wb1-045",3,"Return services whose average latency exceeds the overall service baseline.",index="adv_apm",sourcetype="advanced:apm",function="avg",field="latency_ms",alias="service_avg",dimensions=["service"],required_commands=["search","stats","eventstats","where","table"],required_fragments=["eventstats avg(service_avg) as baseline_avg","where service_avg > baseline_avg"],outputs=["service","service_avg","baseline_avg"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Compute service_avg, use eventstats avg(service_avg) as baseline_avg, then filter above baseline.",advanced_category="relative_baseline",reference_query="search index=adv_apm sourcetype=advanced:apm | stats avg(latency_ms) as service_avg by service | eventstats avg(service_avg) as baseline_avg | where service_avg > baseline_avg | table service service_avg baseline_avg"))
    add(_case("wb1-046",3,"Find each user's maximum events observed on any host.",index="adv_auth",sourcetype="advanced:auth",function="max",field="host_count",alias="max_host_count",dimensions=["user"],required_commands=["search","stats","table"],required_fragments=["stats count as host_count by user host","stats max(host_count) as max_host_count by user"],evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use two stats stages: count by user and host, then max host_count by user.",advanced_category="multi_stage_stats",allowed_objects={"fields":["host"]},reference_query="search index=adv_auth sourcetype=advanced:auth | stats count as host_count by user host | stats max(host_count) as max_host_count by user | table user max_host_count"))
    add(_case("wb1-047",3,"Count network traffic by destination IP using the accelerated data model.",index="adv_network",sourcetype="advanced:flow",function="count",alias="flow_count",dimensions=["dest_ip"],bindings={"dest_ip":"All_Traffic.dest_ip"},required_commands=["search","tstats","table"],required_fragments=["from datamodel=Network_Traffic.All_Traffic"],allowed_objects={"data_models":["Network_Traffic.All_Traffic"]},evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use accelerated data model Network_Traffic.All_Traffic and dimension All_Traffic.dest_ip.",advanced_category="tstats",reference_query="search index=adv_network sourcetype=advanced:flow | tstats count as flow_count from datamodel=Network_Traffic.All_Traffic by All_Traffic.dest_ip | table All_Traffic.dest_ip flow_count"))
    add(_case("wb1-048",3,"Calculate authentication failure percentage by application using the approved macro.",index="adv_auth",sourcetype="advanced:auth",function="count",alias="total_count",dimensions=["application"],required_commands=["search","stats","eval","table"],required_fragments=["`approved_auth_scope`","count(eval(auth_result=\"failure\")) as failed_count","eval failure_pct=round((failed_count/total_count)*100"],outputs=["application","total_count","failed_count","failure_pct"],ratios=[{"name":"failure_pct","numerator":"failed_count","denominator":"total_count","scale":100}],allowed_objects={"macros":["approved_auth_scope"],"fields":["auth_result"]},evidence_kind="SYNTAX_CONTEXT",evidence=syntax+"Use macro `approved_auth_scope`; failed_count is count(eval(auth_result=\"failure\")); failure_pct is failed_count/total_count*100.",advanced_category="macro_ratio",reference_query="search index=adv_auth sourcetype=advanced:auth `approved_auth_scope` | stats count as total_count count(eval(auth_result=\"failure\")) as failed_count by application | eval failure_pct=round((failed_count/total_count)*100,2) | table application total_count failed_count failure_pct"))
    return cases


def main() -> int:
    cases = build_cases()
    payload = {
        "schema_version": 1,
        "benchmark_id": "broad_spl_writer_bakeoff_v1",
        "frozen_at": "2026-09-01T00:00:00Z",
        "public_only": True,
        "live_scoring_revision": 2,
        "rag_mode": "RAG_SIMULATED_EVIDENCE_PACKET",
        "tier_counts": {str(tier): sum(case["tier"] == tier for case in cases) for tier in (1, 2, 3)},
        "case_count": len(cases),
        "cases": cases,
    }
    if len(cases) != 48 or payload["tier_counts"] != {"1": 16, "2": 16, "3": 16}:
        raise SystemExit("writer_bakeoff_v1_corpus_count_mismatch")
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
