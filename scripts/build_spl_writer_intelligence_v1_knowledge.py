#!/usr/bin/env python3
"""Build public, generic knowledge packs for SPL Writer Intelligence V1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
SKILL_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_skill_pack.jsonl"
PATTERN_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_pattern_pack.jsonl"
WORKSPACE_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_workspace_pack.jsonl"


def skill(skill_id: str, title: str, commands: list[str], intent: str, pattern: str, notes: str, pitfalls: str, tags: list[str]) -> dict[str, Any]:
    return {
        "id": skill_id,
        "collection": "spl_skill",
        "version": "1.0",
        "title": title,
        "intent": intent,
        "commands": commands,
        "input_requirements": ["approved scope", "approved plan", "verified fields"],
        "output_behavior": notes,
        "semantic_notes": notes,
        "pattern": pattern,
        "pitfalls": pitfalls,
        "tags": tags,
        "examples": [],
        "source": "AGENT_SMITH_GENERIC_SPL_SKILL_V1",
    }


SKILLS = [
    skill("stats_count", "Event count", ["stats"], "count events", "| stats count AS <output> BY <dimensions>", "count has no field argument and collapses events into aggregate rows.", "Do not write count(field); retain all required dimensions and alias.", ["stats", "count", "aggregate"]),
    skill("stats_dc", "Distinct count", ["stats"], "count distinct values", "| stats dc(<field>) AS <output> BY <dimensions>", "dc counts distinct non-null field values.", "Do not replace dc with count or values.", ["stats", "dc", "distinct", "aggregate"]),
    skill("stats_sum", "Numeric sum", ["stats"], "sum numeric values", "| stats sum(<field>) AS <output> BY <dimensions>", "sum totals the approved numeric field.", "Preserve the exact field and output alias.", ["stats", "sum", "aggregate"]),
    skill("stats_avg", "Numeric average", ["stats"], "average numeric values", "| stats avg(<field>) AS <output> BY <dimensions>", "avg computes the arithmetic mean.", "Do not substitute sum or median.", ["stats", "avg", "average", "aggregate"]),
    skill("stats_values", "Unique values", ["stats"], "return unique values", "| stats values(<field>) AS <output> BY <dimensions>", "values returns a deduplicated multivalue result.", "values is not list and is not dc.", ["stats", "values", "unique", "aggregate"]),
    skill("stats_list", "Ordered value list", ["stats"], "return value list", "| stats list(<field>) AS <output> BY <dimensions>", "list preserves repeated values in event order within aggregation limits.", "list is not values.", ["stats", "list", "ordered", "aggregate"]),
    skill("stats_min", "Minimum value", ["stats"], "minimum value", "| stats min(<field>) AS <output> BY <dimensions>", "min chooses the numerically or lexically smallest value.", "min is not earliest.", ["stats", "min", "aggregate"]),
    skill("stats_max", "Maximum value", ["stats"], "maximum value", "| stats max(<field>) AS <output> BY <dimensions>", "max chooses the numerically or lexically greatest value.", "max is not latest.", ["stats", "max", "aggregate"]),
    skill("stats_earliest", "Chronologically earliest value", ["stats"], "value from earliest event", "| stats earliest(<field>) AS <output> BY <dimensions>", "earliest returns the field value associated with the chronologically earliest event.", "Do not substitute min or first.", ["stats", "earliest", "time", "aggregate"]),
    skill("stats_latest", "Chronologically latest value", ["stats"], "value from latest event", "| stats latest(<field>) AS <output> BY <dimensions>", "latest returns the field value associated with the chronologically latest event.", "Do not substitute max or last.", ["stats", "latest", "time", "aggregate"]),
    skill("stats_first", "First encountered value", ["stats"], "first value in search order", "| stats first(<field>) AS <output> BY <dimensions>", "first follows search processing order.", "first is not earliest.", ["stats", "first", "order", "aggregate"]),
    skill("stats_last", "Last encountered value", ["stats"], "last value in search order", "| stats last(<field>) AS <output> BY <dimensions>", "last follows search processing order.", "last is not latest.", ["stats", "last", "order", "aggregate"]),
    skill("table_outputs", "Explicit table projection", ["table"], "project required outputs", "| table <dimensions> <measure_outputs> <derived_outputs>", "table retains exactly the required final fields in readable order.", "Never drop required grouping or calculated fields.", ["table", "output", "projection"]),
    skill("fields_projection", "Field projection", ["fields"], "retain or remove fields", "| fields <required_fields>", "fields controls which fields continue downstream.", "Project only after fields needed by later commands have been consumed.", ["fields", "output", "projection"]),
    skill("sort_results", "Sort aggregate results", ["sort"], "order results", "| sort - <metric>", "A minus sign requests descending order.", "Sort by the approved ranking field after it exists.", ["sort", "ranking"]),
    skill("head_results", "Top-N limit", ["head"], "retain top rows", "| sort - <metric> | head <N>", "head applies after deterministic ranking for top-N semantics.", "head without sort does not guarantee top values.", ["head", "top", "ranking"]),
    skill("rename_alias", "Rename fields", ["rename"], "rename an output field", "| rename <source> AS <target>", "rename changes field identity for downstream commands.", "Prefer aggregate AS aliases when the output is created by stats.", ["rename", "alias", "output"]),
    skill("bin_time", "Time bucketing", ["bin"], "bucket events by time", "| bin _time span=<span> | stats <measure> BY _time <dimensions>", "bin mutates _time into fixed buckets before aggregation.", "Use the exact approved span.", ["bin", "time", "bucket"]),
    skill("timechart_series", "Time-series chart", ["timechart"], "aggregate over time", "| timechart span=<span> <aggregate> BY <series_dimension>", "timechart emits _time buckets and optional split-by series.", "Preserve the aggregate field, alias semantics, span, and split-by dimension.", ["timechart", "time", "series"]),
    skill("time_transport", "Time bounds", ["search"], "bounded time window", "Place earliest_time and latest_time in tool_args, not inline SPL.", "Transport time bounds constrain execution without polluting SPL.", "Do not invent or change analyst-owned time bounds.", ["time", "earliest", "latest", "tool_args"]),
    skill("eval_expression", "Derived fields", ["eval"], "calculate a field", "| eval <output>=<expression>", "eval creates or updates fields before downstream use.", "Use only approved fields and deterministic expressions.", ["eval", "derived", "calculation"]),
    skill("where_filter", "Post-calculation filter", ["where"], "filter using expressions", "| where <aggregate_or_derived_field> <operator> <value>", "where evaluates expressions and is appropriate after stats for aggregate thresholds.", "Do not move post-aggregation thresholds into the base search.", ["where", "threshold", "post_aggregation"]),
    skill("eval_case", "Conditional classification", ["eval"], "map conditions to categories", "| eval <output>=case(<condition1>,<value1>,<condition2>,<value2>,true(),<default>)", "case evaluates conditions in order and returns the first matching value.", "Include an approved default only when specified.", ["eval", "case", "classification"]),
    skill("eval_coalesce", "First non-null field", ["eval"], "normalize alternative fields", "| eval <output>=coalesce(<field1>,<field2>,<field3>)", "coalesce selects the first non-null argument.", "Argument order is semantic and must follow verified bindings.", ["eval", "coalesce", "normalization"]),
    skill("rex_named_capture", "Regex field extraction", ["rex"], "extract a field from text", "| rex field=<source> \"<regex with (?<output>...)>\"", "rex creates a named field from an approved source field such as _raw.", "Escape the regex and use the required capture name.", ["rex", "extract", "regex"]),
    skill("spath_extract", "JSON field extraction", ["spath"], "extract a JSON path", "| spath input=<source> path=<json.path> output=<field>", "spath maps a JSON path to a concrete output field.", "Do not invent path names; use supplied evidence.", ["spath", "json", "extract"]),
    skill("lookup_enrichment", "Lookup enrichment", ["lookup"], "enrich events", "| lookup <approved_lookup> <input_field> OUTPUT <output_fields>", "lookup adds approved enrichment fields before aggregation.", "Never invent lookup names or join fields.", ["lookup", "enrichment"]),
    skill("eventstats_global", "Aggregate while preserving rows", ["eventstats"], "attach aggregate baseline", "| eventstats <aggregate> AS <output> [BY <dimension>]", "eventstats calculates aggregates and appends them to each current row.", "Unlike stats, eventstats preserves the current rows.", ["eventstats", "baseline", "aggregate"]),
    skill("streamstats_rolling", "Rolling aggregate", ["streamstats"], "rolling or cumulative metric", "| sort 0 <order_fields> | streamstats [window=<N>] <aggregate> AS <output> BY <dimension>", "streamstats is order-sensitive and preserves the stream.", "Sort explicitly when chronological or grouped order is required.", ["streamstats", "rolling", "ordered"]),
    skill("mvexpand_values", "Expand multivalue field", ["mvexpand"], "one row per multivalue element", "| mvexpand <multivalue_field>", "mvexpand expands each value before aggregation.", "Do not use values() as a substitute for expansion.", ["mvexpand", "multivalue"]),
    skill("mv_functions", "Multivalue calculations", ["eval"], "transform multivalue fields", "| eval <output>=mvfilter(<predicate>)", "mvcount, mvindex, mvfilter, and mvjoin operate on multivalue fields.", "Select only the operation authorized by the plan.", ["multivalue", "mvcount", "mvindex", "mvfilter"]),
    skill("tstats_datamodel", "Accelerated data-model aggregation", ["tstats"], "aggregate an approved data model", "| tstats <aggregate> AS <output> FROM datamodel=<model>.<dataset> BY <qualified_dimensions>", "tstats uses data-model-qualified fields and approved accelerated datasets.", "Do not mix ordinary index scope into the tstats FROM clause or invent data models.", ["tstats", "datamodel", "accelerated"]),
    skill("ratio_percentage", "Ratio or percentage", ["stats", "eval"], "derive a resolved ratio", "| stats <numerator> <denominator> BY <dimensions> | eval <output>=<numerator>/<denominator>*<scale>", "Compute only resolved numerator, denominator, and scale; guard zero denominators when required.", "Do not invent numerator semantics.", ["ratio", "percentage", "eval"]),
    skill("baseline_comparison", "Compare to aggregate baseline", ["stats", "eventstats", "where"], "filter groups against a baseline", "| stats <aggregate> AS <metric> BY <dimension> | eventstats <baseline_aggregate>(<metric>) AS <baseline> | where <metric> > <baseline>", "First create group metrics, then attach a global baseline, then compare.", "Do not collapse rows with a second stats unless requested.", ["baseline", "eventstats", "where"]),
    skill("multi_stage_aggregation", "Multi-stage aggregation", ["stats"], "aggregate an aggregate", "| stats <first_aggregate> AS <intermediate> BY <dimensions> | stats <second_aggregate>(<intermediate>) AS <output> BY <remaining_dimensions>", "Each stage has explicit grain; the second stage consumes the first output.", "Retain required dimensions at each grain.", ["multi_stage", "stats", "composition"]),
    skill("macro_invocation", "Approved macro scope", ["search"], "invoke an approved macro", "search `<approved_macro>` <additional approved predicates>", "Backtick macros are workspace objects and may be used only when explicitly approved.", "Never invent or rename a macro.", ["macro", "scope", "workspace"]),
]


def pattern(pattern_id: str, shape: str, commands: list[str], required_inputs: list[str], outputs: list[str], generic_spl: str, tags: list[str]) -> dict[str, Any]:
    return {
        "id": pattern_id,
        "collection": "spl_pattern",
        "version": "1.0",
        "analytical_shape": shape,
        "commands": commands,
        "semantic_roles": tags,
        "required_inputs": required_inputs,
        "produced_outputs": outputs,
        "complexity": "multi_stage" if len(commands) > 2 else "single_stage",
        "generic_spl": generic_spl,
        "validation_status": "GENERIC_STRUCTURE_VALIDATED",
        "source": "AGENT_SMITH_AUTHORED_GENERIC_PATTERN_V1",
        "tags": tags,
    }


PATTERNS = [
    pattern("aggregate_by_dimension", "aggregate by one dimension", ["search", "stats", "table"], ["scope", "aggregate", "dimension", "alias"], ["dimension", "aggregate output"], "search index=<index> sourcetype=<sourcetype> | stats <function>(<field>) AS <alias> BY <dimension> | table <dimension> <alias>", ["stats", "aggregate"]),
    pattern("count_by_two_dimensions", "count by two dimensions", ["search", "stats", "table"], ["scope", "two dimensions"], ["dimensions", "count alias"], "search index=<index> sourcetype=<sourcetype> | stats count AS <alias> BY <dimension1> <dimension2> | table <dimension1> <dimension2> <alias>", ["count", "dimensions"]),
    pattern("post_aggregate_threshold", "aggregate threshold", ["search", "stats", "where", "table"], ["scope", "measure", "threshold"], ["dimension", "measure"], "search index=<index> sourcetype=<sourcetype> | stats <aggregate> AS <metric> BY <dimension> | where <metric> <operator> <threshold> | table <dimension> <metric>", ["where", "threshold"]),
    pattern("top_n_groups", "top ranked groups", ["search", "stats", "sort", "head", "table"], ["scope", "measure", "rank field", "limit"], ["dimension", "measure"], "search index=<index> sourcetype=<sourcetype> | stats <aggregate> AS <metric> BY <dimension> | sort - <metric> | head <N> | table <dimension> <metric>", ["sort", "head", "top"]),
    pattern("derived_case_then_stats", "derive category then aggregate", ["search", "eval", "stats", "table"], ["scope", "case conditions", "derived field"], ["derived dimension", "measure"], "search index=<index> sourcetype=<sourcetype> | eval <category>=case(<conditions>) | stats count AS <count_alias> BY <category> | table <category> <count_alias>", ["eval", "case"]),
    pattern("coalesce_then_distinct", "normalize identities then distinct count", ["search", "eval", "stats", "table"], ["scope", "ordered identity fields"], ["dimension", "distinct count"], "search index=<index> sourcetype=<sourcetype> | eval <normalized>=coalesce(<field1>,<field2>) | stats dc(<normalized>) AS <alias> BY <dimension> | table <dimension> <alias>", ["coalesce", "dc"]),
    pattern("rex_then_count", "extract text then aggregate", ["search", "rex", "stats", "table"], ["scope", "source text", "named capture"], ["extracted field", "count"], "search index=<index> sourcetype=<sourcetype> | rex field=_raw \"<generic named capture>\" | stats count AS <alias> BY <captured_field> | table <captured_field> <alias>", ["rex", "extract"]),
    pattern("spath_then_values", "extract JSON then aggregate", ["search", "spath", "stats", "table"], ["scope", "JSON path", "output field"], ["dimension", "values output"], "search index=<index> sourcetype=<sourcetype> | spath input=_raw path=<path> output=<field> | stats values(<field>) AS <alias> BY <dimension> | table <dimension> <alias>", ["spath", "json"]),
    pattern("lookup_then_count", "lookup enrichment then aggregate", ["search", "lookup", "stats", "table"], ["scope", "lookup", "join field", "enrichment field"], ["enrichment dimension", "count"], "search index=<index> sourcetype=<sourcetype> | lookup <lookup> <join_field> OUTPUT <enriched_field> | stats count AS <alias> BY <enriched_field> | table <enriched_field> <alias>", ["lookup", "enrichment"]),
    pattern("group_percentage", "percentage of total by group", ["search", "stats", "eventstats", "eval", "table"], ["scope", "group", "numerator", "denominator", "scale"], ["group", "counts", "percentage"], "search index=<index> sourcetype=<sourcetype> | stats count AS <group_count> BY <dimension> | eventstats sum(<group_count>) AS <total_count> | eval <percentage>=<group_count>/<total_count>*100 | table <dimension> <group_count> <percentage>", ["eventstats", "ratio", "percentage"]),
    pattern("rolling_count", "rolling count by entity", ["search", "sort", "streamstats", "table"], ["scope", "entity", "order field"], ["entity", "rolling count"], "search index=<index> sourcetype=<sourcetype> | sort 0 <dimension> _time | streamstats count AS <rolling_count> BY <dimension> | table <dimension> <rolling_count>", ["streamstats", "rolling"]),
    pattern("binned_stats", "fixed-bin time aggregation", ["search", "bin", "stats", "table"], ["scope", "span", "measure"], ["_time", "dimensions", "measure"], "search index=<index> sourcetype=<sourcetype> | bin _time span=<span> | stats count AS <alias> BY _time <dimension> | table _time <dimension> <alias>", ["bin", "time"]),
    pattern("timechart_split", "timechart split series", ["search", "timechart"], ["scope", "span", "aggregate", "series"], ["_time", "series"], "search index=<index> sourcetype=<sourcetype> | timechart span=<span> <aggregate>(<field>) BY <dimension>", ["timechart", "series"]),
    pattern("multivalue_expand_count", "expand multivalue then count", ["search", "mvexpand", "stats", "table"], ["scope", "multivalue field"], ["expanded value", "count"], "search index=<index> sourcetype=<sourcetype> | mvexpand <field> | stats count AS <alias> BY <field> | table <field> <alias>", ["mvexpand", "multivalue"]),
    pattern("service_baseline", "group average above global baseline", ["search", "stats", "eventstats", "where", "table"], ["scope", "value", "group"], ["group average", "baseline"], "search index=<index> sourcetype=<sourcetype> | stats avg(<value>) AS <group_avg> BY <dimension> | eventstats avg(<group_avg>) AS <baseline_avg> | where <group_avg> > <baseline_avg> | table <dimension> <group_avg> <baseline_avg>", ["eventstats", "baseline"]),
    pattern("two_stage_max", "maximum per-group intermediate", ["search", "stats", "stats", "table"], ["scope", "inner dimensions", "outer dimension"], ["outer dimension", "maximum"], "search index=<index> sourcetype=<sourcetype> | stats count AS <intermediate> BY <dimension1> <dimension2> | stats max(<intermediate>) AS <output> BY <dimension1> | table <dimension1> <output>", ["multi_stage", "max"]),
    pattern("tstats_grouped_count", "accelerated grouped count", ["tstats", "table"], ["approved data model", "qualified dimension"], ["dimension", "count"], "| tstats count AS <alias> FROM datamodel=<model>.<dataset> BY <qualified_dimension> | table <qualified_dimension> <alias>", ["tstats", "datamodel"]),
    pattern("macro_scoped_stats", "approved macro scope and aggregation", ["search", "stats", "table"], ["approved macro", "measure", "dimension"], ["dimension", "measure"], "search `<approved_macro>` | stats <aggregate> AS <alias> BY <dimension> | table <dimension> <alias>", ["macro", "scope"]),
]


def workspace(entity_id: str, entity_type: str, title: str, content: str, *, tags: list[str], metadata: dict[str, Any] | None = None, compatible_scopes: list[str] | None = None) -> dict[str, Any]:
    return {
        "id": entity_id,
        "collection": "workspace",
        "version": "1.0",
        "entity_type": entity_type,
        "title": title,
        "content": content,
        "tags": tags,
        "metadata": metadata or {},
        "compatible_scopes": compatible_scopes or [],
        "source": "PUBLIC_SYNTHETIC_NORTHSTAR_WORKSPACE_V1",
        "trusted_as": "REFERENCE_DATA",
    }


WORKSPACE = [
    workspace("dataset_identity_auth", "dataset", "Northstar authentication dataset", "Authentication events are in index ns_identity and sourcetype northstar:auth. account_name is the native user, device_name is the native host, and auth_result contains outcomes including denied.", tags=["authentication", "user", "host", "outcome"], metadata={"index":"ns_identity","sourcetype":"northstar:auth"}, compatible_scopes=["ns_identity|northstar:auth"]),
    workspace("dataset_proxy", "dataset", "Northstar proxy dataset", "Proxy events are in index ns_proxy and sourcetype northstar:proxy. outbound_bytes is the outbound byte measure and proxy_category is the application category.", tags=["proxy", "outbound", "bytes", "application"], metadata={"index":"ns_proxy","sourcetype":"northstar:proxy"}, compatible_scopes=["ns_proxy|northstar:proxy"]),
    workspace("dataset_endpoint_process", "dataset", "Northstar process dataset", "Endpoint process events are in index ns_endpoint and sourcetype northstar:process. ImageName is the calculated process name and device_id identifies the endpoint.", tags=["process", "endpoint", "host", "executable"], metadata={"index":"ns_endpoint","sourcetype":"northstar:process"}, compatible_scopes=["ns_endpoint|northstar:process"]),
    workspace("dataset_dns", "dataset", "Northstar DNS dataset", "DNS events are in index ns_dns and sourcetype northstar:dns. client_ip is the source address and dns_domain is the destination domain.", tags=["dns", "source ip", "domain"], metadata={"index":"ns_dns","sourcetype":"northstar:dns"}, compatible_scopes=["ns_dns|northstar:dns"]),
    workspace("dataset_web", "dataset", "Northstar web dataset", "Web events are in index ns_web and sourcetype northstar:web. request_path is the URI and client_address is the web source address.", tags=["web", "uri", "source ip", "http"], metadata={"index":"ns_web","sourcetype":"northstar:web"}, compatible_scopes=["ns_web|northstar:web"]),
    workspace("dataset_network_flow", "dataset", "Northstar network flow dataset", "Network flows are in index ns_network and sourcetype northstar:flow. remote_address is destination IP and category is the enriched threat category.", tags=["network", "flow", "destination ip", "threat"], metadata={"index":"ns_network","sourcetype":"northstar:flow"}, compatible_scopes=["ns_network|northstar:flow"]),
    workspace("dataset_api", "dataset", "Northstar API dataset", "API telemetry is in index ns_apps and sourcetype northstar:api. response_code is HTTP status and service_name is the application service.", tags=["api", "http status", "application", "service"], metadata={"index":"ns_apps","sourcetype":"northstar:api"}, compatible_scopes=["ns_apps|northstar:api"]),
    workspace("dataset_cloud_audit", "dataset", "Northstar cloud audit dataset", "Administrative audit events are in index ns_cloud and sourcetype northstar:cloud:audit. principal_name is the user identity. northstar:cloud:events is incompatible.", tags=["cloud", "audit", "administrative", "user"], metadata={"index":"ns_cloud","sourcetype":"northstar:cloud:audit"}, compatible_scopes=["ns_cloud|northstar:cloud:audit"]),
    workspace("dataset_vpn", "dataset", "Northstar VPN dataset", "VPN events are in index ns_vpn and sourcetype northstar:vpn. account_name is the user and auth_result value DENY represents failure.", tags=["vpn", "authentication", "user", "denied"], metadata={"index":"ns_vpn","sourcetype":"northstar:vpn"}, compatible_scopes=["ns_vpn|northstar:vpn"]),
    workspace("field_identity_user", "field_mapping", "Authentication user mapping", "For northstar:auth, semantic user maps exactly to account_name.", tags=["user", "identity", "authentication"], metadata={"semantic_role":"user","field":"account_name"}, compatible_scopes=["ns_identity|northstar:auth"]),
    workspace("field_identity_host", "field_mapping", "Authentication host mapping", "For northstar:auth, semantic host maps exactly to device_name.", tags=["host", "device", "authentication"], metadata={"semantic_role":"host","field":"device_name"}, compatible_scopes=["ns_identity|northstar:auth"]),
    workspace("field_auth_outcome", "field_mapping", "Authentication outcome mapping", "For northstar:auth and northstar:vpn, authentication outcome is auth_result. The approved failure literals are dataset-specific.", tags=["authentication", "outcome", "failure"], metadata={"semantic_role":"authentication_outcome","field":"auth_result"}, compatible_scopes=["ns_identity|northstar:auth","ns_vpn|northstar:vpn"]),
    workspace("field_proxy_bytes", "field_mapping", "Outbound byte mapping", "For northstar:proxy, semantic bytes_out maps exactly to outbound_bytes.", tags=["bytes", "outbound", "proxy"], metadata={"semantic_role":"bytes_out","field":"outbound_bytes"}, compatible_scopes=["ns_proxy|northstar:proxy"]),
    workspace("field_proxy_category", "field_mapping", "Proxy application mapping", "For northstar:proxy, application grouping maps to proxy_category.", tags=["application", "proxy", "category"], metadata={"semantic_role":"application","field":"proxy_category"}, compatible_scopes=["ns_proxy|northstar:proxy"]),
    workspace("field_process_name", "calculated_field", "Calculated process name", "ImageName is the approved calculated process_name for northstar:process.", tags=["process", "name", "executable"], metadata={"semantic_role":"process_name","field":"ImageName"}, compatible_scopes=["ns_endpoint|northstar:process"]),
    workspace("field_endpoint_device", "field_mapping", "Endpoint host mapping", "device_id is the approved host field for northstar:process.", tags=["endpoint", "host", "device"], metadata={"semantic_role":"host","field":"device_id"}, compatible_scopes=["ns_endpoint|northstar:process"]),
    workspace("field_dns_source", "field_alias", "DNS source address alias", "For northstar:dns, source IP maps to client_ip.", tags=["dns", "source", "ip"], metadata={"semantic_role":"src_ip","field":"client_ip"}, compatible_scopes=["ns_dns|northstar:dns"]),
    workspace("field_dns_domain", "field_alias", "DNS domain alias", "For northstar:dns, destination domain maps to dns_domain.", tags=["dns", "domain", "destination"], metadata={"semantic_role":"dest_domain","field":"dns_domain"}, compatible_scopes=["ns_dns|northstar:dns"]),
    workspace("field_web_source", "field_alias", "Web source address alias", "For northstar:web, source IP maps to client_address, not client_ip.", tags=["web", "source", "ip"], metadata={"semantic_role":"src_ip","field":"client_address"}, compatible_scopes=["ns_web|northstar:web"]),
    workspace("field_web_uri", "field_mapping", "Web URI mapping", "For northstar:web, URI path maps to request_path.", tags=["web", "uri", "path"], metadata={"semantic_role":"uri_path","field":"request_path"}, compatible_scopes=["ns_web|northstar:web"]),
    workspace("field_flow_destination", "field_mapping", "Flow destination mapping", "For northstar:flow, destination IP maps to remote_address.", tags=["network", "destination", "ip"], metadata={"semantic_role":"dest_ip","field":"remote_address"}, compatible_scopes=["ns_network|northstar:flow"]),
    workspace("field_api_status", "field_mapping", "API status mapping", "For northstar:api, HTTP status maps to response_code.", tags=["api", "http", "status"], metadata={"semantic_role":"http_status","field":"response_code"}, compatible_scopes=["ns_apps|northstar:api"]),
    workspace("field_api_service", "field_mapping", "API service mapping", "For northstar:api, application maps to service_name.", tags=["api", "service", "application"], metadata={"semantic_role":"application","field":"service_name"}, compatible_scopes=["ns_apps|northstar:api"]),
    workspace("field_cloud_user", "field_mapping", "Cloud administrative user", "For northstar:cloud:audit, user maps to principal_name.", tags=["cloud", "audit", "user"], metadata={"semantic_role":"user","field":"principal_name"}, compatible_scopes=["ns_cloud|northstar:cloud:audit"]),
    workspace("field_normalized_user", "calculated_field", "Normalized endpoint user", "normalized_user is calculated as lower(account_name) before aggregation in northstar:process.", tags=["user", "normalize", "endpoint"], metadata={"semantic_role":"user","field":"normalized_user","expression":"lower(account_name)"}, compatible_scopes=["ns_endpoint|northstar:process"]),
    workspace("lookup_asset_inventory", "lookup", "Asset inventory enrichment", "Approved lookup ns_asset_inventory joins on device_id and outputs owner.", tags=["asset", "owner", "lookup", "endpoint"], metadata={"lookup":"ns_asset_inventory","join_field":"device_id","outputs":["owner"]}, compatible_scopes=["ns_endpoint|northstar:process"]),
    workspace("lookup_threat_intel", "lookup", "Threat intelligence enrichment", "Approved lookup ns_threat_intel joins on remote_address and outputs category.", tags=["threat", "category", "lookup", "network"], metadata={"lookup":"ns_threat_intel","join_field":"remote_address","outputs":["category"]}, compatible_scopes=["ns_network|northstar:flow"]),
    workspace("macro_web_scope", "macro", "Approved web scope macro", "Macro ns_web_scope is approved only for Northstar web searches and is invoked with backticks.", tags=["web", "macro", "scope"], metadata={"macro":"ns_web_scope"}, compatible_scopes=["ns_web|northstar:web"]),
    workspace("macro_vpn_scope", "macro", "Approved VPN scope macro", "Macro ns_vpn_scope is approved only for Northstar VPN searches and is invoked with backticks.", tags=["vpn", "macro", "scope"], metadata={"macro":"ns_vpn_scope"}, compatible_scopes=["ns_vpn|northstar:vpn"]),
    workspace("datamodel_authentication", "data_model", "Authentication data model", "Approved accelerated data model Authentication.Authentication uses qualified field Authentication.user.", tags=["authentication", "datamodel", "accelerated", "user"], metadata={"data_model":"Authentication.Authentication","fields":["Authentication.user"]}, compatible_scopes=["ns_identity|northstar:auth"]),
    workspace("datamodel_web", "data_model", "Web data model", "Approved accelerated data model Web.Web uses qualified field Web.http_method.", tags=["web", "http", "datamodel", "accelerated"], metadata={"data_model":"Web.Web","fields":["Web.http_method"]}, compatible_scopes=["ns_web|northstar:web"]),
    workspace("saved_api_errors", "saved_search_convention", "API server-error convention", "Northstar API server-error searches use response_code>=500 and group by service_name when application service is required.", tags=["api", "error", "status", "service"], metadata={"predicate_field":"response_code","operator":">=","value":500}, compatible_scopes=["ns_apps|northstar:api"]),
    workspace("distractor_windows_auth", "dataset", "Legacy Windows authentication", "Legacy Windows authentication uses index legacy_windows and sourcetype WinEventLog:Security with TargetUserName.", tags=["authentication", "windows", "user"], metadata={"index":"legacy_windows","sourcetype":"WinEventLog:Security"}, compatible_scopes=["legacy_windows|WinEventLog:Security"]),
    workspace("distractor_cloud_events", "dataset", "Northstar cloud event stream", "General cloud event stream uses index ns_cloud and sourcetype northstar:cloud:events; it is not the administrative audit source.", tags=["cloud", "event"], metadata={"index":"ns_cloud","sourcetype":"northstar:cloud:events"}, compatible_scopes=["ns_cloud|northstar:cloud:events"]),
    workspace("distractor_firewall", "dataset", "Northstar firewall telemetry", "Firewall events use index ns_network and sourcetype northstar:firewall; dst is a native address field.", tags=["network", "firewall", "destination"], metadata={"index":"ns_network","sourcetype":"northstar:firewall"}, compatible_scopes=["ns_network|northstar:firewall"]),
    workspace("distractor_proxy_ingress", "field_mapping", "Proxy ingress bytes", "inbound_bytes is inbound traffic and must not be used for outbound byte requests.", tags=["proxy", "bytes", "inbound"], metadata={"semantic_role":"bytes_in","field":"inbound_bytes"}, compatible_scopes=["ns_proxy|northstar:proxy"]),
    workspace("distractor_endpoint_path", "field_mapping", "Endpoint process path", "ExecutablePath is a process path field, not the approved calculated process name.", tags=["process", "path", "endpoint"], metadata={"semantic_role":"process_path","field":"ExecutablePath"}, compatible_scopes=["ns_endpoint|northstar:process"]),
    workspace("distractor_asset_lookup", "lookup", "Retired asset lookup", "legacy_asset_catalog is retired and is not approved for Northstar endpoint enrichment.", tags=["asset", "lookup", "legacy"], metadata={"lookup":"legacy_asset_catalog"}, compatible_scopes=[]),
    workspace("distractor_user_email", "field_alias", "Email identity field", "email_address represents an email identity in collaboration data, not the account identity used by authentication data.", tags=["user", "email", "identity"], metadata={"semantic_role":"email","field":"email_address"}, compatible_scopes=["ns_collab|northstar:collaboration"]),
]


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows), encoding="utf-8")


def main() -> int:
    write_jsonl(SKILL_PATH, SKILLS)
    write_jsonl(PATTERN_PATH, PATTERNS)
    write_jsonl(WORKSPACE_PATH, WORKSPACE)
    print(json.dumps({"skills": len(SKILLS), "patterns": len(PATTERNS), "workspace": len(WORKSPACE)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
