#!/usr/bin/env python3
"""Regression tests for analyst-facing UI layout structure."""

from __future__ import annotations

import os
import ast
import importlib.util
import inspect
import io
import json
import re
import subprocess
import sys
import tempfile
import time
import types
from datetime import datetime, timezone
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

_runtime_spec = importlib.util.spec_from_file_location(
    "_agtsmith_runtime_config_test_source",
    Path(__file__).resolve().parents[1] / "runtime_config.py",
)
_runtime_source = importlib.util.module_from_spec(_runtime_spec)
assert _runtime_spec.loader is not None
_runtime_spec.loader.exec_module(_runtime_source)


def _install_stub_modules() -> None:
    stubs: dict[str, types.ModuleType] = {}

    mod = types.ModuleType("langgraph_agentic_soc")
    mod.run_agentic_investigation = lambda *args, **kwargs: {}
    stubs["langgraph_agentic_soc"] = mod

    mod = types.ModuleType("langgraph_case_state")
    mod.bootstrap_graph_case_state = lambda *args, **kwargs: {}
    mod.snapshot_graph_case_state = lambda *args, **kwargs: {}
    stubs["langgraph_case_state"] = mod

    mod = types.ModuleType("langgraph_multi_model_soc")
    mod.describe_multi_model_graph = lambda *args, **kwargs: {}
    mod.run_multi_model_soc = lambda *args, **kwargs: {}
    stubs["langgraph_multi_model_soc"] = mod

    mod = types.ModuleType("local_learning")
    mod.ensure_learning_registry = lambda *args, **kwargs: None
    mod.generate_self_learn_candidates = lambda *args, **kwargs: {}
    mod.learning_registry_summary = lambda *args, **kwargs: {}
    mod.load_learning_registry = lambda *args, **kwargs: {"records": []}
    mod.load_learning_progress = lambda *args, **kwargs: {}
    mod.set_learning_record_status = lambda *args, **kwargs: False
    stubs["local_learning"] = mod

    mod = types.ModuleType("minimal_question_to_answer")
    mod.map_question_to_template = lambda *args, **kwargs: types.SimpleNamespace(
        intent="failed_login_activity",
        summary_hint="layout",
        query="search index=test | head 20",
        row_limit=20,
        earliest_time="-24h",
        latest_time="now",
    )
    mod.run_splunk_get_indexes = lambda *args, **kwargs: {}
    mod.run_splunk_get_info = lambda *args, **kwargs: {}
    mod.run_splunk_get_metadata = lambda *args, **kwargs: {}
    mod.run_splunk_query_args = lambda *args, **kwargs: {"structured": {"results": [], "total_rows": 0}}
    mod.summarize_with_ollama_model = lambda *args, **kwargs: ""
    mod.template_to_query_args = lambda *args, **kwargs: {"query": "search index=test", "earliest_time": "-24h", "latest_time": "now"}
    mod.MCPRequestTimeout = type("MCPRequestTimeout", (TimeoutError,), {})
    stubs["minimal_question_to_answer"] = mod

    mod = types.ModuleType("ollama_log_stream")
    mod.LocalLogSourceRegistry = type("LocalLogSourceRegistry", (), {})
    mod.RemoteLogSourceRegistry = type("RemoteLogSourceRegistry", (), {})
    mod.StreamParams = type("StreamParams", (), {})
    mod.check_remote_health = lambda *args, **kwargs: {"ok": True}
    mod.format_sse = lambda *args, **kwargs: b""
    mod.get_remote_health_url = lambda *args, **kwargs: ""
    mod.redact_secrets = lambda value: value
    mod.infer_level = lambda value: "info"
    mod.line_matches_filters = lambda *args, **kwargs: True
    mod.utc_now_iso = lambda: "2026-07-29T00:00:00+00:00"
    mod.RemoteLogSource = type("RemoteLogSource", (), {})
    mod.role_allowed = lambda role: True
    stubs["ollama_log_stream"] = mod

    mod = types.ModuleType("ollama_ops_monitor")
    mod.build_local_log_command = lambda *args, **kwargs: ""
    mod.collect_ops_snapshot = lambda *args, **kwargs: {}
    mod.collect_analyst_ops_summary = lambda *args, **kwargs: {
        "connected": True,
        "connection_state": "connected",
        "host": "127.0.0.1:11434",
        "models_loaded": 2,
        "models_loaded_names": ["planner:latest", "writer:latest"],
        "gpu_vram_used_gb": 1.0,
        "gpu_vram_total_gb": 8.0,
        "gpu_utilization_pct": 42.0,
        "gpu_metrics_available": True,
        "gpu_metrics_reason": "",
        "gpu_metrics_source": "nvidia_smi",
        "cpu_utilization_pct": 18.5,
        "cpu_metrics_available": True,
        "cpu_metrics_reason": "",
        "cpu_engaged": True,
        "gpu_engaged": True,
        "compute_target": "hybrid",
        "updated_at": "2026-07-29T00:00:00+00:00",
    }
    mod.ollama_log_config_status = lambda *args, **kwargs: {}
    mod.probe_ollama_host = lambda *args, **kwargs: {"connected": False, "models_loaded": []}
    stubs["ollama_ops_monitor"] = mod

    mod = types.ModuleType("investigation_playbooks")
    mod.playbook_for_intent = lambda *args, **kwargs: {}
    mod.playbook_target_order = lambda *args, **kwargs: []
    mod.playbook_targets_for_intent = lambda *args, **kwargs: []
    stubs["investigation_playbooks"] = mod

    mod = types.ModuleType("environment_profile")
    mod.INDEX_ALIASES_OVERRIDE_PATH = Path("/tmp/index_aliases_override.json")
    mod.load_environment_profile = lambda *args, **kwargs: {}
    mod.suggest_domains_for_question = lambda *args, **kwargs: []
    mod.load_index_alias_overrides = lambda *args, **kwargs: {}
    mod.save_index_alias_overrides = lambda aliases, **kwargs: Path("/tmp/index_aliases_override.json")
    mod.infer_index_aliases_from_profile = lambda *args, **kwargs: {}
    mod.build_index_alias_map = lambda *args, **kwargs: {}
    stubs["environment_profile"] = mod

    mod = types.ModuleType("runtime_config")
    mod.investigation_model_assignments = _runtime_source.investigation_model_assignments
    mod.investigation_model = _runtime_source.investigation_model
    mod.bound_investigation_timeout = _runtime_source.bound_investigation_timeout
    mod.DEFAULT_MODEL_AGENTIC_CONTINUATION_REVIEWER = _runtime_source.DEFAULT_MODEL_AGENTIC_CONTINUATION_REVIEWER
    mod.DEFAULT_MODEL_EVIDENCE_REVIEWER = _runtime_source.DEFAULT_MODEL_EVIDENCE_REVIEWER
    mod.DEFAULT_MODEL_FINAL_SUMMARY = _runtime_source.DEFAULT_MODEL_FINAL_SUMMARY
    mod.DEFAULT_MODEL_PEER_REVIEWER = _runtime_source.DEFAULT_MODEL_PEER_REVIEWER
    mod.DEFAULT_MODEL_PEER_REVIEWER_2 = _runtime_source.DEFAULT_MODEL_PEER_REVIEWER_2
    mod.DEFAULT_MODEL_QUERY_PLANNER = _runtime_source.DEFAULT_MODEL_QUERY_PLANNER
    mod.DEFAULT_MODEL_QUERY_PLANNER_FALLBACK = _runtime_source.DEFAULT_MODEL_QUERY_PLANNER_FALLBACK
    mod.DEFAULT_MODEL_QUERY_REPAIR = _runtime_source.DEFAULT_MODEL_QUERY_REPAIR
    mod.DEFAULT_MODEL_QUERY_WRITER = _runtime_source.DEFAULT_MODEL_QUERY_WRITER
    mod.DEFAULT_MODEL_SECURITY_REVIEWER = _runtime_source.DEFAULT_MODEL_SECURITY_REVIEWER
    mod.DEFAULT_MODEL_ASSIGNMENTS = dict(_runtime_source.DEFAULT_MODEL_ASSIGNMENTS)
    mod.DEFAULT_OLLAMA_HOST = _runtime_source.DEFAULT_OLLAMA_HOST
    mod.MODEL_ASSIGNMENT_KEYS = list(_runtime_source.MODEL_ASSIGNMENT_KEYS)
    mod.MODEL_PROFILE_ENV_KEY = _runtime_source.MODEL_PROFILE_ENV_KEY
    mod.MODEL_PULL_EXTRA_KEYS = list(_runtime_source.MODEL_PULL_EXTRA_KEYS)
    mod.MODEL_ROLE_FAMILIES = _runtime_source.MODEL_ROLE_FAMILIES
    mod.UI_ENV_PATH = Path("/tmp/agtsmith-ui.env")
    mod.display_path = lambda path: str(path)
    mod.detect_model_profile = _runtime_source.detect_model_profile
    mod.expected_ollama_models = _runtime_source.expected_ollama_models
    mod.model_stack_summary = _runtime_source.model_stack_summary
    mod.apply_model_family_assignments = lambda values: dict(values)
    mod.auto_assign_recommended_model_stack = _runtime_source.auto_assign_recommended_model_stack
    mod.model_assignment_readiness = _runtime_source.model_assignment_readiness
    mod.resolve_effective_model_assignments = _runtime_source.resolve_effective_model_assignments
    mod.get_edge_llm_enabled = lambda: False
    mod.get_edge_llm_host = lambda: ""
    mod.get_edge_llm_model = lambda: ""
    mod.get_edge_llm_role = lambda: ""
    mod.get_edge_llm_timeout_sec = lambda: "60"
    mod.get_env_profile_auto_refresh_enabled = lambda: True
    mod.get_env_profile_refresh_interval_minutes = lambda: 60
    mod.get_model_assignment = _runtime_source.get_model_assignment
    mod.get_soc_ui_session_timeout_min = lambda: "60"
    mod.get_soc_ui_session_remember_timeout_min = lambda: "480"
    mod.get_ollama_host = lambda: ""
    mod.get_semantic_disposition_mode = lambda: "prefer"
    mod.is_local_ollama_host = lambda host=None: True
    mod.get_splunk_base_url = lambda: ""
    mod.get_splunk_mcp_url = lambda: ""
    mod.get_runtime_secret = lambda name, default="": default
    mod.get_runtime_setting = lambda name, default="": default
    mod.parse_env_file = lambda path: ([], {})
    mod.write_env_file = lambda updates, path: None
    stubs["runtime_config"] = mod

    mod = types.ModuleType("case_store")
    mod.build_case_timeline = lambda *args, **kwargs: []
    mod.case_store_backend = lambda *args, **kwargs: "memory"
    mod.load_case = lambda *args, **kwargs: {}
    mod.load_case_node = lambda *args, **kwargs: {}
    mod.list_recent_cases = lambda *args, **kwargs: []
    mod.persist_case_result = lambda *args, **kwargs: {}
    stubs["case_store"] = mod

    mod = types.ModuleType("langgraph_minimal_flow")
    mod.determine_splunk_tool = lambda question, intent: ("splunk_run_query", "demo", {}, "deterministic")
    stubs["langgraph_minimal_flow"] = mod

    mod = types.ModuleType("mcp_deterministic_routing")
    mod.resolve_mcp_chat_pipeline = lambda question, pipeline: (
        "assisted",
        {"requested_pipeline": pipeline or "assisted", "effective_pipeline": "assisted", "auto_routed": False},
    )
    mod.classify_mcp_deterministic_eligibility = lambda question: {"eligible": False, "reason": "stub"}
    stubs["mcp_deterministic_routing"] = mod

    for name, module in stubs.items():
        sys.modules[name] = module


# Import-only stubs must not replace native runtime modules for later suites.
# Keep the loaded UI object local while restoring sys.modules after import.
with mock.patch.dict(sys.modules):
    _install_stub_modules()
    sys.modules.pop("web_ui_server", None)
    import web_ui_server as wus


class _PageElements(HTMLParser):
    """Inspect real markup, excluding IDs embedded in script string literals."""
    def __init__(self, source: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.feed(source)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))

    handle_startendtag = handle_starttag


def _investigation_function(name: str) -> str:
    """Extract the actual top-level page function, not a reimplemented renderer."""
    match = re.search(rf"(?m)^(?:    )?(?:async )?function {re.escape(name)}\(", wus.APP_HTML)
    if not match:
        raise AssertionError(f"Investigation function missing: {name}")
    line_end = wus.APP_HTML.index("\n", match.start())
    first_line = wus.APP_HTML[match.start():line_end]
    if first_line.rstrip().endswith("}"):
        return first_line
    end = wus.APP_HTML.index("\n    }", line_end) + len("\n    }")
    return wus.APP_HTML[match.start():end]


_TRAIL_DOM_HARNESS = r"""
const assert=require('assert');
class Element {
  constructor(tag='div'){this.tagName=tag;this.textContent='';this.innerHTML='';this.style={};this.attrs={};this.children=[];this.hidden=false;this.disabled=false;this.value='';this.checked=false;this.options=[{},{}];this.dataset={};this.classList={add(){},remove(){},toggle(){},contains(){return false;}};}
  append(...nodes){this.children.push(...nodes);}replaceChildren(...nodes){this.children=nodes;this.textContent='';}
  setAttribute(name,value){this.attrs[name]=String(value);}removeAttribute(name){delete this.attrs[name];}getAttribute(name){return this.attrs[name]??null;}
  focus(){}querySelector(){return null;}querySelectorAll(){return[];}closest(){return this.parentElement||this;}
}
const elements=new Map(),$=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
const document={getElementById:$,createElement:tag=>new Element(tag),createTextNode:value=>Object.assign(new Element('#text'),{textContent:value}),querySelector:()=>$('workspace-spl-action'),querySelectorAll:()=>[]};
$('status').parentElement=new Element('div');
const window={};
let lastAskResult=null,inspectingSavedNode=false,pendingContinuationState=null,lastSavedQueryRecordId='saved',dismissedSavedQuerySuggestionId='dismissed',selectedFollowup=null;
let investigationRunActive=false,trailRenderedVersion='',trailComposerIdentity='',trailComposerValidation=null,trailComposeModeAutomatic=false,selectedEntry=null,trailNewDatasetMode=null,trailFollowupModeOverrideKey='';
const esc=value=>String(value??''),trail=()=>({selectedEntry:()=>selectedEntry,selectedResult:()=>selectedEntry?.result,isHistorical:()=>selectedEntry?.historical===true,stagedSelection:()=>null,classifyOutcome:r=>window.LegionInvestigationTrail.classifyOutcome(r),inspect:()=>({latestKey:''})});
const trailRows=r=>[r?.__ui_sample_rows,r?.sample_rows,r?.spl_results_preview,r?.evidence?.top_entities].find(v=>Array.isArray(v)&&v.length)||[];
const trailRenderFullEvidence=()=>{},trailUpdatePlaybook=()=>{},renderSavedQuerySuggestionBanner=()=>{},renderSelectedFollowup=()=>{};
"""

# Exercise the actual common classifier rather than a second fixture implementation.
_TRAIL_DOM_HARNESS += "\nnew Function('window'," + json.dumps(
    (Path(__file__).resolve().parents[2] / 'assets/legion/investigation-trail.js').read_text()
) + ")(window);\n"

_TRAIL_PUBLIC_ASSETS = {
    "investigation-trail.js": "text/javascript; charset=utf-8",
    "investigation-output-info.js": "text/javascript; charset=utf-8",
    "investigation-trail.css": "text/css; charset=utf-8",
    "investigation-view.js": "text/javascript; charset=utf-8",
}


def _data_domain_profile_fixture() -> dict[str, object]:
    return {
        "timestamp_utc": "2026-08-17T20:00:00+00:00",
        "time_window": {"earliest_time": "-7d", "latest_time": "now"},
        "counts": {"index_count": 2, "sourcetype_count": 2, "field_inventory_sourcetypes": 1},
        "indexes": [
            {
                "index": "windows_sysmon",
                "sourcetypes": ["XmlWinEventLog"],
                "sourcetype_event_counts": {"XmlWinEventLog": 12345},
                "error": "",
            },
            {"index": "empty_index", "sourcetypes": [], "sourcetype_event_counts": {}, "error": ""},
        ],
        "sourcetype_semantics": {
            "XmlWinEventLog": {
                "description": "Windows Event Log in XML channel format.",
                "confidence": "high",
                "field_aliases": {"event_code": ["EventCode"], "process": ["Image", "CommandLine"]},
                "use_cases": ["process_review"],
            }
        },
        "index_sourcetype_field_inventory": {
            "windows_sysmon": {
                "XmlWinEventLog": {
                    "sample_size": 100,
                    "timestamp_utc": "2026-08-17T20:00:00+00:00",
                    "fields": [
                        {"field": "EventCode", "count": 100, "distinct_count": 3, "sample_values": ["1", "3", "7"]},
                        {
                            "field": "Image",
                            "count": 98,
                            "distinct_count": 8,
                            "sample_values": ["C:\\Windows\\System32\\svchost.exe"],
                        },
                        {"field": "CommandLine", "count": 50, "distinct_count": 5, "sample_values": ["cmd.exe /c whoami"]},
                        {"field": "SparseField", "count": 2, "distinct_count": 1, "sample_values": ["rare"]},
                        {"field": "NoValues", "count": 0, "distinct_count": 0, "sample_values": ["[]"]},
                    ],
                }
            }
        },
        "sourcetype_field_inventory": {},
        "index_activity": {"windows": {"-24h": [{"index": "windows_sysmon", "count": 1000}]}},
    }


def _data_domain_refresh_fixture(*, stale: bool = False) -> dict[str, object]:
    return {
        "state": "ready",
        "detail": "Environment profile refresh completed successfully.",
        "maintenance": {
            "profile_stale": stale,
            "profile_age_minutes": 130 if stale else 2,
            "auto_refresh_enabled": True,
            "refresh_interval_minutes": 60,
        },
    }


class WebUiLayoutTests(unittest.TestCase):
    def test_investigation_packaging_cannot_rerun_splunk(self) -> None:
        source = inspect.getsource(wus._finalize_ask_response)
        self.assertNotIn("run_splunk_query_args(", source)
        self.assertFalse(
            wus._mcp_would_rerun_splunk(
                {
                    "selected_tool": "splunk_run_query",
                    "query_args": {"query": "search index=main | head 1"},
                }
            )
        )

    def test_structured_pivot_resolves_server_candidate_not_client_spl(self) -> None:
        server_candidate = {
            "signature": "sig-1",
            "query_args": {
                "query": "search index=main | head 10",
                "earliest_time": "-24h",
                "latest_time": "now",
                "row_limit": 10,
            },
        }
        with mock.patch.object(
            wus,
            "load_case_node",
            return_value={"pivot_context": {"pivot_candidates": [server_candidate]}},
        ):
            _context, candidate = wus._authoritative_structured_pivot(
                {"case_id": "case-1", "current_node_id": "node-1"},
                {"signature": "sig-1", "query_args": {"query": "| delete"}},
            )
        self.assertEqual(candidate["query_args"]["query"], "search index=main | head 10")

    def test_structured_pivot_rejects_unrecognized_signature(self) -> None:
        with mock.patch.object(
            wus,
            "load_case_node",
            return_value={"pivot_context": {"pivot_candidates": []}},
        ):
            with self.assertRaisesRegex(PermissionError, "pivot_candidate_not_authorized"):
                wus._authoritative_structured_pivot(
                    {"case_id": "case-1", "current_node_id": "node-1"},
                    {"signature": "client-only"},
                )

    def test_structured_pivot_cannot_execute_before_validation(self) -> None:
        from investigation_evidence import build_evidence_packet
        from investigation_pivots import build_investigation_pivots
        question = 'Show records in index=fixture sourcetype=native over the last hour'
        args = {'query': 'search index=fixture sourcetype=native',
                'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10}
        inventory = {'indexes': [{'index': 'fixture', 'sourcetypes': ['native']}]}
        parent = {'question': question, 'supported': True, 'execution_status': 'complete',
                  'results_complete': True, 'rows_returned': 1, 'total_rows': 1,
                  'selected_tool': 'splunk_run_query', 'query_args': args,
                  'graph_checkpoint': {'version': '1.0', 'persistent': True,
                                       'request_anchor_epoch': 1792756800},
                  'spl_results_preview': [{'host': 'alpha'}],
                  'coverage_authority': {'datasets': [{'index': 'fixture', 'sourcetype': 'native'}]}}
        packet = build_evidence_packet(question, parent)
        pivots = build_investigation_pivots(question, packet, {'status': 'not_needed'},
            parent_query=args, inventory=inventory)
        selected = next(p for p in pivots if p.get('target_field') == 'host')
        parent['investigation'] = {'version': '2.0', 'evidence': packet,
                                  'analysis': {'status': 'not_needed'}, 'pivots': pivots}
        parent['pivot_context'] = {'case_id': 'fixture-case', 'current_node_id': 'parent-node'}
        with mock.patch.object(wus, 'load_case_node', return_value=parent) as load, mock.patch(
            'environment_profile.load_environment_profile', return_value=inventory
        ), mock.patch.object(wus, 'run_multi_model_soc', side_effect=PermissionError('execution_blocked:normal_graph_validation')) as graph, mock.patch.object(
            wus, 'run_splunk_query_args'
        ) as direct_search:
            with self.assertRaisesRegex(PermissionError, 'normal_graph_validation'):
                wus._run_structured_pivot_investigation(question='untrusted client wording',
                    pivot_context={'case_id': 'fixture-case', 'current_node_id': 'parent-node'},
                    pivot_candidate={'signature': selected['signature'],
                                     'query_args': {'query': 'search index=* | delete'}},
                    session_id='session', write_artifact=False)
            graph.assert_called_once()
            self.assertEqual(graph.call_args.args[0], selected['next_question'])
            self.assertEqual(graph.call_args.kwargs['request_time_bounds'], selected['proposed_time'])
            self.assertEqual(graph.call_args.kwargs['execution_time_context'], {
                'mode': 'saved_parent_anchor', 'request_anchor_epoch': 1792756800,
                'requested_bounds': {'earliest_time': '-1h', 'latest_time': 'now'}})
            self.assertEqual(graph.call_args.kwargs['parent_investigation']['evidence']['packet_id'], packet['packet_id'])
            load.assert_called_with('fixture-case', 'parent-node')
            direct_search.assert_not_called()
            graph.reset_mock()
            with self.assertRaisesRegex(ValueError, 'pivot_context_expired'):
                wus._run_structured_pivot_investigation(question=question,
                    pivot_context={'case_id': 'fixture-case', 'current_node_id': 'parent-node'},
                    pivot_candidate={'signature': 'not-a-stored-candidate'},
                    session_id='session', write_artifact=False)
            graph.assert_not_called()
            direct_search.assert_not_called()

    def test_public_error_payload_hides_exception_detail(self) -> None:
        payload = wus._public_error_payload(
            RuntimeError("Authorization: Bearer should-never-reach-browser"),
            request_id="req_test",
        )
        serialized = json.dumps(payload)
        self.assertNotIn("should-never-reach-browser", serialized)
        self.assertEqual(payload["request_id"], "req_test")
        self.assertIn(payload["code"], wus.USER_ERROR_MESSAGES)

    def test_query_audit_applies_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_root = Path(tmp)
            audit_log = audit_root / "query_runs.jsonl"
            with mock.patch.object(wus, "AUDIT_ROOT", audit_root), mock.patch.object(
                wus,
                "QUERY_AUDIT_LOG",
                audit_log,
            ), mock.patch.object(
                wus,
                "redact_secrets",
                side_effect=lambda value: value.replace("Bearer secret-value", "Bearer [REDACTED]"),
            ) as redact:
                wus._append_query_audit({"question": "Authorization: Bearer secret-value"})
            written = audit_log.read_text(encoding="utf-8")
        redact.assert_called_once()
        self.assertNotIn("secret-value", written)
        self.assertIn("[REDACTED]", written)

    def test_demo_quality_grounding_fails_closed_without_profile(self) -> None:
        with mock.patch.object(
            wus,
            "get_runtime_secret",
            return_value="1",
        ), mock.patch.object(
            wus,
            "load_environment_profile",
            return_value={},
        ):
            with self.assertRaisesRegex(RuntimeError, "environment_profile_required"):
                wus._require_grounded_environment_if_configured()

        with mock.patch.object(
            wus,
            "get_runtime_secret",
            return_value="1",
        ), mock.patch.object(
            wus,
            "load_environment_profile",
            return_value={"indexes": [{"index": "main"}]},
        ):
            wus._require_grounded_environment_if_configured()

    def test_configure_page_never_returns_saved_token_to_browser(self) -> None:
        html = wus._configure_page_body()
        self.assertNotIn("Reveal token", html)
        self.assertNotIn("Copy token", html)
        self.assertNotIn("cfg-splunk-token-view", html)
        source = inspect.getsource(wus.Handler._api_config_runtime_secret_get)
        self.assertNotIn('"value"', source)
        self.assertIn('"masked"', source)

    def test_investigation_starts_empty_and_names_historical_scope_truthfully(self) -> None:
        page = _PageElements(wus.APP_HTML)
        questions = [attrs for tag, attrs in page.elements if tag == "textarea" and attrs.get("id") == "question"]
        self.assertEqual(len(questions), 1)
        self.assertNotIn(">Show failed login activity in the last 24 hours</textarea>", wus.APP_HTML)
        self.assertIn("Historical Dataset", wus.APP_HTML)
        self.assertIn('id="trail-initial"', wus.APP_HTML)
        narrative = next(attrs for _, attrs in page.elements if attrs.get("id") == "trail-narrative")
        self.assertIn("hidden", narrative)
        self.assertIn('aria-label="Run investigation"', wus.APP_HTML)

    def test_data_domains_maintenance_reports_profile_and_rag_freshness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile_path = root / "profile.json"
            source_path = root / "search-index.json"
            rag_path = root / "rag-index.json"
            profile_path.write_text(
                '{"timestamp_utc": "' + datetime.now(timezone.utc).isoformat() + '"}',
                encoding="utf-8",
            )
            source_path.write_text("{}", encoding="utf-8")
            rag_path.write_text("{}", encoding="utf-8")
            now = time.time()
            os.utime(rag_path, (now - 60, now - 60))
            os.utime(source_path, (now, now))

            with mock.patch.object(wus, "ENV_PROFILE_PATH", profile_path), mock.patch.object(
                wus,
                "DEFAULT_SPL_OFFLINE_DOCS_SOURCE",
                source_path,
            ), mock.patch.object(
                wus,
                "SPL_OFFLINE_DOCS_RAG_PATH",
                rag_path,
            ), mock.patch.dict(
                os.environ,
                {"SPL_OFFLINE_DOCS_SOURCE": str(source_path)},
            ):
                meta = wus._data_domains_maintenance_meta()

        self.assertFalse(meta["profile_stale"])
        self.assertTrue(meta["offline_docs_source_available"])
        self.assertTrue(meta["offline_docs_rag_stale"])
        self.assertTrue(meta["next_refresh_due_utc"])
        self.assertTrue(meta["auto_refresh_enabled"])
        self.assertEqual(meta["refresh_interval_minutes"], 60)

    def test_data_domains_maintenance_hides_next_due_when_auto_refresh_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile_path = root / "profile.json"
            profile_path.write_text(
                '{"timestamp_utc": "' + datetime.now(timezone.utc).isoformat() + '"}',
                encoding="utf-8",
            )
            with mock.patch.object(wus, "ENV_PROFILE_PATH", profile_path), mock.patch.object(
                wus, "get_env_profile_auto_refresh_enabled", lambda: False
            ):
                meta = wus._data_domains_maintenance_meta()
        self.assertFalse(meta["auto_refresh_enabled"])
        self.assertEqual(meta["next_refresh_due_utc"], "")

    def test_env_profile_auto_refresh_due_respects_toggle_and_progress(self) -> None:
        with mock.patch.object(wus, "get_env_profile_auto_refresh_enabled", lambda: False):
            self.assertFalse(wus._env_profile_auto_refresh_due())
        with mock.patch.object(wus, "get_env_profile_auto_refresh_enabled", lambda: True), mock.patch.object(
            wus, "_environment_profile_exists", lambda: False
        ):
            self.assertFalse(wus._env_profile_auto_refresh_due())
        with mock.patch.object(wus, "get_env_profile_auto_refresh_enabled", lambda: True), mock.patch.object(
            wus, "_environment_profile_exists", lambda: True
        ), mock.patch.object(wus, "_environment_profile_refresh_in_progress", lambda: True):
            self.assertFalse(wus._env_profile_auto_refresh_due())
        with mock.patch.object(wus, "get_env_profile_auto_refresh_enabled", lambda: True), mock.patch.object(
            wus, "_environment_profile_exists", lambda: True
        ), mock.patch.object(
            wus, "_environment_profile_refresh_in_progress", lambda: False
        ), mock.patch.object(
            wus, "get_env_profile_refresh_interval_minutes", lambda: 60
        ), mock.patch.object(
            wus,
            "_data_domains_maintenance_meta",
            lambda: {"profile_age_minutes": 61},
        ):
            self.assertTrue(wus._env_profile_auto_refresh_due())
        with mock.patch.object(wus, "get_env_profile_auto_refresh_enabled", lambda: True), mock.patch.object(
            wus, "_environment_profile_exists", lambda: True
        ), mock.patch.object(
            wus, "_environment_profile_refresh_in_progress", lambda: False
        ), mock.patch.object(
            wus, "get_env_profile_refresh_interval_minutes", lambda: 60
        ), mock.patch.object(
            wus,
            "_data_domains_maintenance_meta",
            lambda: {"profile_age_minutes": 5},
        ):
            self.assertFalse(wus._env_profile_auto_refresh_due())

    def test_configure_page_exposes_data_domains_scheduler_controls(self) -> None:
        html = wus._configure_page_body_rendered()
        self.assertIn('id="cfg-env-auto-refresh-enabled"', html)
        self.assertIn('id="cfg-env-auto-refresh-interval"', html)
        self.assertIn('value="60"', html)
        self.assertIn('value="240"', html)
        self.assertIn('value="1440"', html)
        self.assertIn("ENV_PROFILE_AUTO_REFRESH_ENABLED", html)
        self.assertIn("ENV_PROFILE_REFRESH_INTERVAL_MINUTES", html)
        self.assertIn('id="cfg-semantic-disposition-mode"', html)
        self.assertIn("AGTSMITH_SEMANTIC_DISPOSITION_MODE", html)
        self.assertIn('<option value="observe">Observe</option>', html)
        self.assertIn('<option value="prefer">Prefer</option>', html)
        self.assertIn('<option value="enforce">Enforce</option>', html)
        # The saved schedule determines the controls after the runtime response arrives.
        self.assertIn("autoRefreshBox.checked = String(payload.ENV_PROFILE_AUTO_REFRESH_ENABLED ?? '1') !== '0'", html)
        self.assertIn("cfgSetValue('cfg-env-auto-refresh-interval', payload.ENV_PROFILE_REFRESH_INTERVAL_MINUTES || '60')", html)

    def test_environment_explorer_uses_exact_profile_inventory_and_real_samples(self) -> None:
        payload = wus._environment_explorer_payload(
            _data_domain_profile_fixture(),
            refresh_meta=_data_domain_refresh_fixture(),
            splunk_search_url_base="https://splunk.example/en-US/app/search/search",
        )
        self.assertEqual(payload["summary"]["index_count"], 2)
        self.assertEqual(payload["summary"]["sourcetype_count"], 2)
        self.assertEqual(payload["summary"]["event_count"], 1000)
        self.assertEqual(payload["summary"]["event_window"], "24h")
        self.assertEqual(payload["default_selection"], {"index": "windows_sysmon", "sourcetype": "XmlWinEventLog"})
        domain = payload["indexes"][0]["sourcetypes"][0]
        self.assertEqual(domain["name"], "XmlWinEventLog")
        self.assertEqual(domain["event_count"], 12345)
        self.assertEqual(domain["inventory_scope"], "Exact index + sourcetype")
        by_name = {field["name"]: field for field in domain["fields"]}
        self.assertEqual(by_name["EventCode"]["coverage_percent"], 100)
        self.assertEqual(by_name["EventCode"]["signal"], "High")
        self.assertEqual(by_name["EventCode"]["category"], "Event")
        self.assertIn("event patterns", by_name["EventCode"]["why_it_matters"])
        self.assertTrue(by_name["EventCode"]["key_field"])
        self.assertEqual(by_name["CommandLine"]["coverage_percent"], 50)
        self.assertEqual(by_name["CommandLine"]["signal"], "Good")
        self.assertEqual(by_name["CommandLine"]["category"], "Process")
        self.assertFalse(by_name["CommandLine"]["key_field"])
        self.assertEqual(by_name["SparseField"]["signal"], "Limited")
        self.assertEqual(by_name["SparseField"]["category"], "")
        self.assertIn("no known semantic classification", by_name["SparseField"]["why_it_matters"])
        self.assertEqual(by_name["NoValues"]["sample_values"], [])
        self.assertIn("No deterministic hunting use", by_name["NoValues"]["why_it_matters"])
        self.assertIn("svchost.exe", by_name["Image"]["sample_values"][0])
        self.assertTrue(domain["sample_sets"])

    def test_environment_explorer_page_matches_master_detail_contract(self) -> None:
        with mock.patch.object(wus, "_load_environment_profile_payload", return_value=_data_domain_profile_fixture()), mock.patch.object(
            wus, "_environment_profile_refresh_status", return_value=_data_domain_refresh_fixture(stale=True)
        ), mock.patch.object(
            wus, "_splunk_search_url_base", return_value="https://splunk.example/en-US/app/search/search"
        ):
            html = wus._environment_explorer_page_body()
        for expected in (
            'class="envd-summary"',
            'id="envd-index-list"',
            'id="envd-detail"',
            'id="envd-field-inspector"',
            'id="envd-inspector-content"',
            "Indexes &amp; Sourcetypes",
            "Search indexes or sourcetypes",
            "Sample Events",
            "Run in Search",
            "Wipe and refresh",
            "View all ${all.length} fields",
        ):
            self.assertIn(expected, html)
        self.assertIn("data-action=\"select-sourcetype\"", html)
        self.assertIn("data-copy", html)
        self.assertIn("envd-field-identity", html)
        self.assertIn("envd-key-marker", html)
        self.assertIn("envd-field-category", html)
        self.assertIn("envd-sample-more", html)
        self.assertIn("envd-field-row ${categoryToken}${selected ? ' is-selected' : ''}", html)
        self.assertIn('data-action="select-field"', html)
        self.assertIn('data-category="${attr(category)}"', html)
        self.assertIn("Select a field to inspect its values, coverage, and hunting usefulness.", html)
        self.assertIn("let selectedFieldName = selectedSourcetype?.fields?.[0]?.name || '';", html)
        self.assertIn("selectedFieldName = selectedSourcetype?.fields?.[0]?.name || ''; inspectorOpen = false;", html)
        for column in ("field", "category", "samples", "coverage", "signal", "description"):
            self.assertIn(f'data-column="{column}"', html)
        self.assertIn("Profile stale", html)
        self.assertIn("| head 100", html)
        self.assertIn("URLSearchParams", html)
        self.assertNotIn("envx-domain-grid", html)
        self.assertNotIn("Show Raw Environment Profile JSON", html)
        self.assertNotIn("expandedFields", html)
        self.assertNotIn("is-expanded", html)
        self.assertNotIn("envd-field-more", html)
        self.assertNotIn('data-action="toggle-field"', html)

    def test_field_insight_is_deterministic_first_and_explicitly_on_demand(self) -> None:
        html = wus._ENV_EXPLORER_PAGE_TEMPLATE
        for marker in (
            "Field Insight",
            "AI Guidance",
            "Explain with AI",
            "Model-generated guidance",
            "Deterministic field evidence remains the authority",
            "requestFieldInsight",
            "/api/environment/field-insight",
            "Analyzing field…",
            "Refresh AI insight",
            "Suggestion withheld because it did not pass query validation.",
        ):
            self.assertIn(marker, html)
        self.assertEqual(html.count("/api/environment/field-insight"), 1)
        self.assertLess(html.index("function requestFieldInsight"), html.index("legionActivityFetch('/api/environment/field-insight'"))
        self.assertIn("function renderFieldInspector", html)
        self.assertIn("renderFieldInspector();", html)
        field_rows = html[html.index("function fieldRowsHtml"):html.index("function sampleViewHtml")]
        self.assertNotIn("fieldInsightHtml(field)", field_rows)
        self.assertNotIn("envd-field-insight", field_rows)
        self.assertIn("content.innerHTML = field ? fieldInsightHtml(field)", html)
        self.assertIn("renderFieldInspector();\n        try", html)
        self.assertIn("AI guidance could not be generated. Deterministic field details remain available.", html)
        self.assertIn("availableFields.has(String(item))", html)
        self.assertIn('data-action="select-field" data-field="${attr(item)}"', html)
        for model in wus.DEFAULT_MODEL_ASSIGNMENTS.values():
            self.assertNotIn(model, html)

    def test_field_insight_uses_stable_panel_and_responsive_drawer(self) -> None:
        html = wus._ENV_EXPLORER_PAGE_TEMPLATE
        self.assertIn("grid-template-columns:minmax(320px,24%) minmax(610px,1fr) minmax(300px,22%)", html)
        self.assertIn("height:clamp(610px,calc(100dvh - 270px),840px)", html)
        self.assertIn(".envd-detail-head{position:sticky", html)
        self.assertIn("@media(max-width:1599px)", html)
        self.assertIn("panel.dataset.presentation = window.matchMedia('(max-width: 1599px)').matches ? 'drawer' : 'panel'", html)
        self.assertIn(".envd-field-inspector.is-open", html)
        self.assertIn("envd-inspector-backdrop", html)
        self.assertIn("close-inspector", html)
        field_rows = html[html.index("function fieldRowsHtml"):html.index("function sampleViewHtml")]
        self.assertNotIn("aria-expanded", field_rows)

    def test_data_domains_visual_hierarchy_uses_real_category_tokens(self) -> None:
        html = wus._ENV_EXPLORER_PAGE_TEMPLATE
        for marker in (
            "function categoryClass(category)",
            "function categoryLabel(category)",
            "function coverageClass(coverage)",
            "cat-network",
            "cat-asset",
            "cat-source",
            "cat-identity",
            "cat-process",
            "cat-event",
            "cat-time",
            "cat-metric",
            "cat-application",
            "cat-unclassified",
            "envd-inspector-section is-description",
            "envd-inspector-section is-values",
            "envd-inspector-section is-why",
            "envd-inspector-section is-evidence",
            "envd-insight-meter",
        ):
            self.assertIn(marker, html)
        self.assertIn("String(category || '').trim() || 'Unclassified'", html)
        self.assertIn("known.has(value) ? `cat-${value}` : 'cat-unclassified'", html)
        self.assertNotIn("field.type || 'String'", html)

    def test_field_table_uses_a_dedicated_category_column_and_accessible_tooltips(self) -> None:
        html = wus._ENV_EXPLORER_PAGE_TEMPLATE
        field_rows = html[html.index("function fieldRowsHtml"):html.index("function sampleViewHtml")]
        self.assertIn('class="envd-field-category-cell"', field_rows)
        self.assertIn('<div class="envd-field-title-line"><span class="envd-field-name"', field_rows)
        self.assertLess(field_rows.index("envd-field-identity"), field_rows.index("envd-field-category-cell"))
        self.assertLess(field_rows.index("envd-field-category-cell"), field_rows.index("envd-samples"))
        self.assertNotIn('<div class="envd-field-title-line"><span class="envd-field-name">${esc(field.name)}</span><span class="envd-field-category', field_rows)
        self.assertIn("grid-template-columns:minmax(110px,.8fr) 88px minmax(155px,1.35fr) 92px 76px minmax(120px,.92fr) 22px", html)
        tooltips = {
            "field": "The field name extracted from events in this sourcetype.",
            "category": "Deterministic field classification such as identity, network, event, source, asset, process, or unclassified.",
            "samples": "Representative values observed for this field in the bounded sample.",
            "coverage": "Percentage of sampled events in this sourcetype that contain this field.",
            "signal": "How useful this field appears to be for hunting and grounded SPL based on deterministic profile evidence.",
            "description": "Known or deterministic explanation of what this field represents.",
        }
        for column, copy in tooltips.items():
            self.assertIn(f'data-column="{column}"', html)
            self.assertIn(f'aria-describedby="envd-tip-{column}"', html)
            self.assertIn(f'id="envd-tip-{column}" class="envd-column-tooltip" role="tooltip">{copy}', html)
        self.assertEqual(html.count('role="columnheader" tabindex="0"'), 6)
        self.assertIn(".envd-column-head:hover .envd-column-tooltip,.envd-column-head:focus-visible .envd-column-tooltip", html)
        self.assertIn("pointer-events:none", html)

    def test_field_insight_selection_uses_only_current_profile_field_and_siblings(self) -> None:
        selected = wus._field_insight_selection(
            _data_domain_profile_fixture(),
            index_name="windows_sysmon",
            sourcetype_name="XmlWinEventLog",
            field_name="EventCode",
        )
        self.assertIsNotNone(selected)
        field, siblings = selected or ({}, [])
        self.assertEqual(field["name"], "EventCode")
        self.assertIn("Image", siblings)
        self.assertNotIn("EventCode", siblings)
        self.assertIsNone(
            wus._field_insight_selection(
                _data_domain_profile_fixture(),
                index_name="windows_sysmon",
                sourcetype_name="XmlWinEventLog",
                field_name="not-present",
            )
        )

    def test_field_insight_reuses_security_reviewer_role(self) -> None:
        with mock.patch.object(wus, "get_model_assignment", return_value="configured-analysis-model") as resolve:
            self.assertEqual(wus._field_insight_model(), "configured-analysis-model")
        resolve.assert_called_once_with("OLLAMA_MODEL_SECURITY_REVIEWER", wus.DEFAULT_MODEL_SECURITY_REVIEWER)

    def test_bounded_json_reader_accepts_objects_and_rejects_invalid_shapes(self) -> None:
        handler = object.__new__(wus.Handler)
        body = b'{"index":"enphase","field":"host"}'
        handler.headers = {"Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        self.assertEqual(handler._read_json_body(), {"index": "enphase", "field": "host"})

        list_body = b"[]"
        handler.headers = {"Content-Length": str(len(list_body))}
        handler.rfile = io.BytesIO(list_body)
        with self.assertRaisesRegex(ValueError, "json_object_required"):
            handler._read_json_body()

        handler.headers = {"Content-Length": "20000"}
        handler.rfile = io.BytesIO(b"{}")
        with self.assertRaisesRegex(ValueError, "json_body_too_large"):
            handler._read_json_body()

    def test_investigation_and_mcp_endpoints_use_bounded_json_reader(self) -> None:
        self.assertIn(
            "_read_json_body(max_bytes=65_536)",
            inspect.getsource(wus.Handler._api_mcp_chat),
        )
        self.assertIn(
            "_read_json_body(max_bytes=65_536)",
            inspect.getsource(wus.Handler._stream_mcp_chat),
        )
        post_source = inspect.getsource(wus.Handler.do_POST)
        self.assertGreaterEqual(post_source.count("_read_json_body(max_bytes=65_536)"), 2)

        parsed, error = wus._parse_ask_request_data(
            {"question": "x" * (wus.MAX_ANALYST_QUESTION_CHARS + 1)}
        )
        self.assertEqual(parsed, {})
        self.assertIn("exceeds", str(error))

    def test_mcp_domain_hints_escape_profile_values_before_html_rendering(self) -> None:
        html = wus._mcp_page_body()
        self.assertIn("index=${escHtml(idx)}", html)
        self.assertIn("sts.map((value) => escHtml(value))", html)
        self.assertIn("why: ${escHtml(why || 'keyword/domain match')}", html)

    def test_field_insight_api_uses_one_model_call_then_cache(self) -> None:
        responses: list[tuple[object, dict[str, object]]] = []
        handler = object.__new__(wus.Handler)
        handler._read_json_body = lambda: {
            "index": "windows_sysmon",
            "sourcetype": "XmlWinEventLog",
            "field": "EventCode",
        }
        handler._authenticated_user = lambda: {"username": "operator"}
        handler._json = lambda status, payload: responses.append((status, payload))
        model_output = {
            "summary": "Event identifier.",
            "confidence": "high",
            "likely_semantics": "Windows event identifier.",
            "why_it_matters": ["Groups related activity."],
            "hunting_uses": [],
            "suggested_pivots": ["Image", "hallucinated"],
            "spl_guidance": [{"title": "Counts", "fragment": "| stats count by EventCode"}],
            "caveats": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            cache_path = Path(directory) / "field_insights.json"
            audit_path = Path(directory) / "field_insights.jsonl"
            with mock.patch.object(wus, "_load_environment_profile_payload", return_value=_data_domain_profile_fixture()), mock.patch.object(
                wus, "FIELD_INSIGHT_CACHE_PATH", cache_path
            ), mock.patch.object(wus, "FIELD_INSIGHT_AUDIT_LOG", audit_path), mock.patch.object(
                wus, "_field_insight_model", return_value="configured-analysis-model"
            ), mock.patch.object(wus, "generate_field_insight_guidance", return_value=model_output) as generate:
                handler._api_environment_field_insight_post()
                handler._api_environment_field_insight_post()
        self.assertEqual(generate.call_count, 1)
        self.assertEqual(responses[0][0], 200)
        self.assertFalse(responses[0][1]["cached"])
        self.assertTrue(responses[1][1]["cached"])
        guidance = responses[0][1]["guidance"]
        self.assertEqual(guidance["suggested_pivots"], ["Image"])
        self.assertEqual(guidance["spl_guidance"], [{"title": "Counts", "fragment": "| stats count by EventCode"}])

    def test_field_insight_api_fails_safely_without_replacing_deterministic_evidence(self) -> None:
        responses: list[tuple[object, dict[str, object]]] = []
        handler = object.__new__(wus.Handler)
        handler._read_json_body = lambda: {
            "index": "windows_sysmon",
            "sourcetype": "XmlWinEventLog",
            "field": "EventCode",
        }
        handler._authenticated_user = lambda: {"username": "operator"}
        handler._json = lambda status, payload: responses.append((status, payload))
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(wus, "_load_environment_profile_payload", return_value=_data_domain_profile_fixture()), mock.patch.object(
                wus, "FIELD_INSIGHT_CACHE_PATH", Path(directory) / "field_insights.json"
            ), mock.patch.object(wus, "FIELD_INSIGHT_AUDIT_LOG", Path(directory) / "field_insights.jsonl"), mock.patch.object(
                wus, "_field_insight_model", return_value="configured-analysis-model"
            ), mock.patch.object(wus, "generate_field_insight_guidance", return_value={}):
                handler._api_environment_field_insight_post()
        self.assertEqual(responses[0][0], 503)
        self.assertEqual(responses[0][1]["error"], "field_insight_unavailable")
        self.assertEqual(
            responses[0][1]["detail"],
            "AI guidance could not be generated. Deterministic field details remain available.",
        )

    def test_environment_explorer_scripts_cover_search_prioritization_and_bounded_rendering(self) -> None:
        html = wus._ENV_EXPLORER_PAGE_TEMPLATE
        self.assertIn("const searchMatches = domainQuery", html)
        self.assertIn("searchMatches.slice(0, 6)", html)
        self.assertIn("matching.slice(0, 12)", html)
        self.assertIn("all.slice(0, 14)", html)
        self.assertIn("fieldSort === 'alphabetical'", html)
        self.assertIn("fieldSort === 'coverage'", html)
        self.assertIn("min-height:56px", html)
        self.assertIn(".envd-field-row.is-selected", html)
        self.assertIn("signal_rank", json.dumps(wus._environment_explorer_payload(
            _data_domain_profile_fixture(),
            refresh_meta=_data_domain_refresh_fixture(),
            splunk_search_url_base="",
        )))
        self.assertIn("min-width:0", html)

    def test_environment_explorer_sparse_and_stale_state_remain_truthful(self) -> None:
        profile = _data_domain_profile_fixture()
        profile["indexes"] = [{"index": "empty_index", "sourcetypes": [], "sourcetype_event_counts": {}}]
        profile["counts"] = {"index_count": 1, "sourcetype_count": 0}
        payload = wus._environment_explorer_payload(
            profile,
            refresh_meta=_data_domain_refresh_fixture(stale=True),
            splunk_search_url_base="",
        )
        self.assertEqual(payload["summary"]["coverage_percent"], 0)
        self.assertEqual(payload["summary"]["hunt_readiness"], "Limited")
        self.assertTrue(payload["freshness"]["stale"])
        self.assertEqual(payload["indexes"][0]["sourcetype_count"], 0)

    def test_configure_page_exposes_role_family_model_map(self) -> None:
        html = wus._configure_page_body_rendered()
        self.assertIn('Model Stack', html)
        self.assertIn('id="cfg-session-timeout"', html)
        self.assertIn('id="cfg-session-remember-timeout"', html)
        self.assertIn('id="cfg-family-grid"', html)
        self.assertIn('id="cfg-inventory-table"', html)
        self.assertIn('cfg-family-shell', html)
        self.assertIn('cfg-family-select', html)
        self.assertIn('id="cfg-lane-nav"', html)
        self.assertIn('class="cfg-workspace"', html)
        self.assertNotIn('id="cfg-progress-rail"', html)
        for section in ('connections', 'models', 'environment', 'advanced'):
            self.assertIn(f'data-section="{section}"', html)
        self.assertNotIn('id="cfg-progress-action"', html)
        self.assertNotIn('id="cfg-progress-percent"', html)
        self.assertIn('id="cfg-sticky-footer"', html)
        self.assertIn('Configure UI configure-ui-p4', html)
        self.assertIn('Use recommended stack', html)
        for column in ('Role', 'Assigned model', 'Status'):
            self.assertIn(column, html)
        self.assertIn('data-stage-details=', html)
        self.assertIn('id="cfg-model-planner-fallback"', html)
        self.assertIn('Advanced environment settings', html)
        self.assertIn('id="cfg-index-alias-json"', html)
        self.assertNotIn('id="cfg-lane-health"', html)
        self.assertNotIn('id="cfg-next-action"', html)
        self.assertNotIn('Reset to v1.5.1 Defaults', html)

    def test_configure_page_script_is_valid_javascript(self) -> None:
        html = wus._configure_page_body_rendered()
        start = html.index('<script>')
        end = html.index('</script>', start)
        js = html[start + len('<script>'):end].strip()
        self.assertEqual(js.count('{'), js.count('}'))
        self.assertEqual(js.count('('), js.count(')'))

    def test_investigation_layout_exposes_mode_banner_execution_monitor_and_next_action_workspace(self) -> None:
        html = wus._investigation_page_html({"role": "analyst"})
        for label in ("Splunk MCP Chat", "LangGraph Graph", "Investigation trail", "Asked question",
                      "Examined evidence", "Current finding", "Next move", "Advanced details"):
            self.assertIn(label, html)
        for element_id in ("invest-mode-banner", "run-progress-wrap", "trail-next-actions",
                           "selected-followup-panel", "investigation-settings", "investigation-details",
                           "trail-history-list", "trail-playbook-map"):
            self.assertIn(f'id="{element_id}"', html)
        self.assertIn('class="sidebar-rail"', html)
        self.assertIn('class="app-shell"', html)
        self.assertIn(wus.APP_VERSION_LABEL, html)
        self.assertNotIn('class="topnav"', html)
        self.assertNotIn("Confidence + Why", html)
        self.assertNotIn("Next Action Workspace", html)
        self.assertNotIn("Decision Now", html)
        self.assertIn("trail()?.submission", html)
        self.assertIn("case_id:String(options.case_id", html)
        self.assertIn("parent_node_id:String(options.parent_node_id", html)
        self.assertIn("Selecting a step does not run a search.", html)
        self.assertIn("clearFollowup:", html)
        self.assertIn("trail()?.clearStaged()", html)

    def test_investigation_layout_exposes_collapsible_runtime_rail(self) -> None:
        html = wus._investigation_page_html({"role": "analyst"})
        rail_html = wus._runtime_rail_html()
        self.assertIn('class="runtime-rail"', html)
        self.assertIn('id="runtime-rail-toggle"', html)
        self.assertIn('LangGraph Journey', html)
        self.assertIn('Tasked LLM', html)
        self.assertIn('Ollama Ops', html)
        self.assertLess(rail_html.index('LangGraph Journey'), rail_html.index('Tasked LLM'))
        self.assertLess(rail_html.index('Tasked LLM'), rail_html.index('Ollama Node'))
        self.assertIn('id="runtime-model-summary"', html)
        self.assertIn('id="runtime-ops-gpu-util"', html)
        self.assertIn('id="runtime-ops-cpu-util"', html)
        self.assertIn('id="runtime-ops-device-gpu"', html)
        self.assertIn('id="runtime-ops-device-cpu"', html)
        self.assertIn('id="runtime-ops-device-label"', html)
        self.assertIn('id="runtime-ops-model-label"', html)
        self.assertIn('Ollama Node', html)
        self.assertIn('Task attribution comes from controller model invocations.', html)
        self.assertIn('id="runtime-ops-node"', html)
        self.assertIn('id="runtime-ops-telemetry"', html)
        self.assertIn('updateRuntimeRailFromStage', html)
        self.assertIn('/api/runtime/ops-summary', html)
        self.assertIn('agtsmith_runtime_rail_expanded', html)
        self.assertIn('runtime-rail-pulse', html)
        self.assertIn('runtime-journey-step-time', html)
        self.assertIn('runtime-journey-label-wrap', html)
        self.assertIn('runtime-journey-step.is-skipped', html)
        self.assertIn('markJourneySkipped', html)
        self.assertIn('hydrateSkippedFromResult', html)
        rail = wus._runtime_rail_script(show_ops_link=False)
        self.assertIn('const phaseActive = runActive && Boolean(activeNode);', rail)
        self.assertIn('const modelPhase = phaseActive && Boolean(roleKey);', rail)
        self.assertIn("parallel_compute", rail)
        self.assertIn("'CPU phase'", rail)
        self.assertIn('lastTaskedSnapshot', rail)
        self.assertIn('hydrateLastTaskedFromResult', rail)
        self.assertIn('Last task ·', rail)
        self.assertIn("classList.toggle('is-last'", rail)
        self.assertIn('updateOpsPhaseState();', rail)
        self.assertIn('runtime-ops-keep-warm', html)
        self.assertIn('/api/runtime/ollama-keep-warm', rail)
        self.assertIn('setOllamaKeepWarm', rail)
        self.assertIn('resolveJourneyNode', rail)
        self.assertIn("if (node === 'ingest_question') return '';", rail)
        self.assertIn('runtime-journey-legend', html)
        self.assertIn('writer-path-library', html)
        self.assertIn('writer-path-deterministic', html)
        self.assertIn('writer-path-llm', html)
        self.assertIn('--runtime-rail-width: 248px', html)
        self.assertIn('runtime-ops-full-link" href="/admin/ollama-ops" hidden', html)

    def test_investigation_layout_exposes_journey_playbook_overlay(self) -> None:
        html = wus._investigation_page_html({"role": "analyst"})
        self.assertIn('id="runtime-journey-expand"', html)
        self.assertIn('id="runtime-journey-overlay"', html)
        self.assertIn('id="runtime-journey-overlay-backdrop"', html)
        self.assertIn('id="runtime-journey-overlay-close"', html)
        self.assertIn('id="runtime-journey-overlay-playbook"', html)
        self.assertNotIn('id="runtime-journey-overlay-sidebar"', html)
        self.assertNotIn('runtime-journey-overlay-content', html)
        self.assertIn('id="runtime-journey-overlay-profile"', html)
        self.assertIn('id="runtime-journey-overlay-status"', html)
        self.assertIn('id="runtime-journey-overlay-zoom-out"', html)
        self.assertIn('id="runtime-journey-overlay-zoom-in"', html)
        self.assertIn('id="runtime-journey-overlay-zoom-fit"', html)
        self.assertIn('id="runtime-journey-overlay-zoom-value"', html)
        self.assertIn('runtime-journey-overlay-status-spinner', html)
        self.assertIn('runtime-journey-overlay-status-check', html)
        self.assertIn('runtime-journey-overlay', html)
        self.assertIn('playbook-flowchart', html)
        self.assertIn('playbook-flowchart-svg', html)
        overlay_styles = wus._runtime_journey_overlay_styles()
        self.assertIn('backdrop-filter:blur(16px)', overlay_styles)
        self.assertIn('rgba(15,23,42,.92)', overlay_styles)
        self.assertIn('rgba(62,184,255,.25)', overlay_styles)
        self.assertIn('right:calc(var(--runtime-rail-width, 248px) + 16px)', overlay_styles)
        self.assertIn('min(1500px, calc(100vw - 64px - var(--runtime-rail-width, 248px) - 16px))', overlay_styles)
        self.assertIn('padding:12px 16px 16px 12px', overlay_styles)
        self.assertIn('overflow:auto', overlay_styles)
        self.assertIn('scrollbar-gutter:stable both-edges', overlay_styles)
        self.assertIn('max-width:none', overlay_styles)
        self.assertNotIn('overflow-x:hidden', overlay_styles)
        self.assertNotIn('min-height:640px', overlay_styles)
        self.assertIn('branch-operational', overlay_styles)
        self.assertIn('branch-trunk', overlay_styles)
        self.assertIn('playbook-flow-legend', overlay_styles)
        self.assertIn('playbook-flow-process', overlay_styles)
        self.assertIn('phase-trunk', overlay_styles)
        self.assertIn('phase-operational', overlay_styles)
        self.assertIn('phase-security', overlay_styles)
        self.assertIn('phase-gate', overlay_styles)
        self.assertIn('background-size:28px 28px', overlay_styles)
        self.assertIn('playbook-flow-icon-badge', overlay_styles)
        self.assertIn('runtime-journey-overlay-status-spinner', overlay_styles)
        self.assertNotIn('playbook-flow-spinner-arc', overlay_styles)
        self.assertNotIn('playbook-spinner-spin', overlay_styles)
        self.assertIn('playbook-flow-edge-label-bg', overlay_styles)
        self.assertIn('runtime-journey-overlay-profile-pill', overlay_styles)
        self.assertIn('playbook-flow-phase-time', overlay_styles)
        self.assertIn('playbook-flow-lane-header', overlay_styles)
        rail = wus._runtime_rail_script(show_ops_link=False)
        self.assertIn('openJourneyOverlay', rail)
        self.assertIn('closeJourneyOverlay', rail)
        self.assertIn('renderPlaybookFlowchart', rail)
        self.assertIn('renderPlaybookOverlay', rail)
        self.assertIn('fitPlaybookToViewport', rail)
        self.assertIn('applyPlaybookZoom', rail)
        self.assertIn('handlePlaybookViewportWheel', rail)
        self.assertIn('handlePlaybookDoubleClick', rail)
        self.assertIn('PLAYBOOK_DOUBLE_CLICK_FACTOR = 1.6', rail)
        self.assertIn('centerOnAnchor: true', rail)
        self.assertIn("addEventListener('dblclick', handlePlaybookDoubleClick)", rail)
        self.assertIn('beginPlaybookPan', rail)
        self.assertIn('PLAYBOOK_ZOOM_MIN = 0.1', rail)
        self.assertIn('PLAYBOOK_ZOOM_MAX = 2', rail)
        self.assertIn("playbookZoomMode = 'fit'", rail)
        self.assertIn("playbookViewport.scrollLeft", rail)
        self.assertIn("playbookViewport.scrollTop", rail)
        self.assertIn("addEventListener('wheel', handlePlaybookViewportWheel, { passive: false })", rail)
        self.assertIn('new window.ResizeObserver', rail)
        self.assertNotIn('syncOverlayRuntimeSidebar', rail)
        self.assertIn('updateReviewProfilePill', rail)
        self.assertIn('syncPlaybookCompletedThrough', rail)
        self.assertIn('completeGraphSummarizeStep', rail)
        self.assertIn('playbookCompletedThrough = -1', rail)
        self.assertIn('All paths', rail)
        self.assertIn('appendProcessNodeTitle', rail)
        self.assertIn('edgeDrawOrder', rail)
        from investigation_progress import PLAYBOOK_VIEWBOX  # noqa: WPS433

        self.assertIn(f"const FLOW_VIEWBOX = {json.dumps(PLAYBOOK_VIEWBOX)};", rail)
        self.assertIn('appendPlaybookDefs', rail)
        self.assertIn('nodeGradTrunk', rail)
        self.assertIn('nodeGradOperational', rail)
        self.assertIn('nodeGradMetadata', rail)
        self.assertIn('nodeGradSecurity', rail)
        self.assertIn('nodeGradPending', rail)
        self.assertIn('id="glow"', rail)
        self.assertIn('id="greenGlow"', rail)
        self.assertIn('id="amberGlow"', rail)
        self.assertNotIn('playbook-flow-done-badge', rail)
        self.assertNotIn('appendNodeStatusChrome', rail)
        self.assertIn('updatePlaybookHeaderStatus', rail)
        self.assertIn("playbookRunCompleted = true", rail)
        self.assertIn('PLAYBOOK_EDGES', rail)
        self.assertIn('PLAYBOOK_FLOW', rail)
        self.assertIn('PLAYBOOK_LAYOUT', rail)
        self.assertIn('PLAYBOOK_NODE_TIPS', rail)
        self.assertIn('bindPlaybookNodeTooltips', rail)
        self.assertIn('playbook-node-tooltip', html)
        self.assertIn('playbook-node-tooltip', overlay_styles)
        self.assertIn('PLAYBOOK_ORDER', rail)
        self.assertIn('buildPlaybookFlowchart', rail)
        self.assertIn('appendPlaybookLegend', rail)
        self.assertIn('appendPlaybookFramework', rail)
        self.assertIn('renderPlaybookPhaseTimes', rail)
        self.assertIn("phaseSkipped ? 'skipped'", rail)
        self.assertIn('journeyStageSeconds', rail)
        self.assertIn('PLAYBOOK_TIMING_SOURCE', rail)
        self.assertIn('value.toFixed(3)', rail)
        self.assertIn('presentKeys', rail)
        self.assertIn('finalSeconds > 0 || stageTimingsSec[key] == null', rail)
        self.assertIn('delete stageTimingsSec[key]', rail)
        self.assertIn('recordStageComplete', rail)
        self.assertIn('activateJourneyNode', rail)
        self.assertIn('completedNodes.has(key)', rail)
        self.assertIn('eventPhase', rail)
        self.assertNotIn('playbookTimingsSec', rail)
        self.assertNotIn('playbookStartAt', rail)
        self.assertIn('PLAYBOOK_ICONS', rail)
        self.assertIn('playbookIconPath', rail)
        self.assertIn("'Core flow'", rail)
        self.assertIn('trimPathEnd', rail)
        self.assertIn('bindPlaybookJourneyHoverSync', rail)
        self.assertIn('edgeLabelWidth', rail)
        self.assertIn("'Edge label'", rail)
        self.assertIn('playbook-flow-legend-section', overlay_styles)
        self.assertIn('playbook-flow-legend-edge-bg', overlay_styles)
        self.assertIn("setAttribute('rx', '16')", rail)
        self.assertIn('resolveWriterPathFromResult', rail)
        self.assertIn('applyWriterPathFromResult', rail)
        self.assertIn('writer-path-library', rail)
        rail_styles = wus._runtime_rail_stylesheet()
        self.assertIn('min(1500px, calc(100vw - 64px - var(--runtime-rail-width, 248px) - 16px))', rail_styles)
        self.assertIn('@property --runtime-rail-width', rail_styles)
        self.assertIn('transition:--runtime-rail-width .18s ease', rail_styles)
        self.assertNotIn('transition:width .18s ease, min-width .18s ease', rail_styles)
        self.assertIn('xMidYMin meet', rail)
        self.assertIn('z-index:410', rail_styles)
        self.assertNotIn('runtime-playbook-node', html)
        self.assertNotIn('.playbook-flow-icon {', overlay_styles)
        self.assertNotIn("class='playbook-flow-icon'", rail)

    def test_investigation_runtime_rail_shows_ops_link_for_ops_role(self) -> None:
        html = wus._investigation_page_html({"role": "ops"})
        self.assertIn('id="runtime-ops-full-link"', html)
        self.assertIn('View full Ollama Ops', html)

    def test_inference_node_ops_page_is_multi_node_and_node_specific(self) -> None:
        html = wus._inference_nodes_ops_page_body()
        self.assertIn("const ino$=(id)=>document.getElementById(id)", html)
        self.assertIn('id="infops-node-list"', html)
        self.assertIn('/api/ops/inference-nodes', html)
        self.assertIn('c.accelerators', html)
        self.assertIn('No GPU is required. This is a valid CPU-only node.', html)
        self.assertIn('Logs —', html)
        self.assertIn('node_id=${encodeURIComponent(inoSelected)}', html)
        self.assertIn("ino$('infops-log').textContent=''", html)
        self.assertIn('Telemetry is not configured for this node', html)
        self.assertNotIn('remote Windows', html)

    def test_inference_node_registry_save_is_dispatched_as_post(self) -> None:
        import inspect

        post_source = inspect.getsource(wus.Handler.do_POST)
        get_source = inspect.getsource(wus.Handler.do_GET)
        self.assertIn('parsed.path == "/api/config/inference-nodes"', post_source)
        self.assertIn('self._api_config_inference_nodes_post()', post_source)
        self.assertNotIn('self._api_config_inference_nodes_post()', get_source)

    def test_ops_and_investigation_inline_scripts_compile(self) -> None:
        pages = {
            "inference_ops": wus._inference_nodes_ops_page_body(),
            "investigation": wus._investigation_page_html({"role": "admin"}),
        }
        for page_name, page_html in pages.items():
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", page_html, re.S)
            self.assertTrue(scripts, page_name)
            for index, script in enumerate(scripts):
                proc = subprocess.run(
                    ["node", "-e", "const fs=require('fs');new Function(fs.readFileSync(0,'utf8'))"],
                    input=script,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{page_name} script {index}: {proc.stderr}")

    def test_native_terminal_result_survives_continuation_cleanup_and_drawer_sync(self) -> None:
        helper = (Path(__file__).resolve().parents[2] / "assets/legion/mcp-response.js").read_text()
        harness = _TRAIL_DOM_HARNESS
        harness += "new Function('window','document','location'," + json.dumps(helper) + ")(window,document,{href:'http://fixture/investigation',origin:'http://fixture'});\n"
        for name in ("extractExecutedSPL", "renderPublicRuntimeFacts", "clearContinuationControls",
                     "renderContinuationControls", "renderTrailResult"):
            harness += _investigation_function(name) + "\n"
        harness += r"""
for (const status of ['complete','incomplete','error','not_executed','cancelled']) {
  const r={question:'Recorded ask',pipeline:'multi_model',supported:status==='complete',
    execution_status:status,results_complete:status==='complete',rows_returned:2,
    selected_tool:'splunk_run_query',query_args:{query:'search index=fixture | stats count',earliest_time:'-1h',latest_time:'now'},
    spl_results_preview:[{count:2}],outcome:{success:status==='complete',label:status}};
  const before=JSON.stringify(r);
  pendingContinuationState={stale:true};
  renderTrailResult(r,{});
  clearContinuationControls();
  assert.strictEqual(lastAskResult,r);
  assert.strictEqual(JSON.stringify(r),before);
  assert.strictEqual(pendingContinuationState,null);
  assert.deepStrictEqual(JSON.parse($('output').textContent),r);
  assert.strictEqual($('spl-results').textContent,JSON.stringify(r.spl_results_preview,null,2));
}
const continuation={request:'recorded'};
renderContinuationControls({pipeline:'agentic_loop',loop_control:{human_approval_required:true,continuation_request:continuation}});
assert.strictEqual(pendingContinuationState,continuation);
renderContinuationControls({pipeline:'multi_model',loop_control:{human_approval_required:true,continuation_request:continuation}});
assert.strictEqual(pendingContinuationState,null);
renderTrailResult(null,{});
assert.strictEqual(lastAskResult,null);
assert.strictEqual($('spl-query').textContent,'No SPL was recorded for this step.');
assert.strictEqual($('output').textContent,'No public result available for this step.');
assert.strictEqual($('copy-spl').disabled,true);
assert.strictEqual($('spl-link').hidden,true);
"""
        proc = subprocess.run(["node", "-"], input=harness, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_terminal_progress_clears_all_running_badges_and_phase_states(self) -> None:
        harness = _TRAIL_DOM_HARNESS.replace(
            "const esc=value=>String(value??''),trail=()=>({selectedEntry:()=>selectedEntry,selectedResult:()=>selectedEntry?.result,isHistorical:()=>selectedEntry?.historical===true,stagedSelection:()=>null,classifyOutcome:r=>window.LegionInvestigationTrail.classifyOutcome(r),inspect:()=>({latestKey:''})});",
            "const esc=value=>String(value??'');let trailApi={};const trail=()=>trailApi;"
        )
        harness += r"""
let runAbortController=null,runProgressTimer=null,runStartAt=0,runProgressStageInfo=null;
let trailCancelQueued=false,trailCancelSent=false,pendingForceSavedQueryId='',pendingForceSavedQuestion='',latestCaseRef=null;
const runBtn=$('run'),stopRunBtn=$('stop-run');
const trailSettings=()=>({pipeline:'multi_model',max_steps:3,session_id:'fixture',write_artifact:false,mode:'live'});
const refreshRunningUi=()=>{},trailSyncView=()=>{},setRunProgressFromStageEvent=()=>{};
const dispatched=[],ended=[];let streamFailure=null;
async function legionActivityFetch(url,options){dispatched.push({url,body:JSON.parse(options.body)});return{ok:true};}
async function consumeTrailAskStream(){throw streamFailure;}
trailApi={start(){},end(value){ended.push(value);},complete(){},classifyOutcome:r=>window.LegionInvestigationTrail.classifyOutcome(r)};
"""
        harness += _investigation_function("syncInvestRunButtons") + "\n"
        harness += _investigation_function("trailStatus") + "\n"
        harness += _investigation_function("cancelInvestigationRun") + "\n"
        harness += _investigation_function("executeInvestigation") + r"""
(async()=>{
await executeInvestigation({question:''});
assert.strictEqual(dispatched.length,0);
assert.strictEqual($('status').textContent,'Enter an investigation question before starting.');
assert.strictEqual($('status').closest('.trail-live-status').hidden,false);
for(const [code,name,message,expected] of [
  ['CANCELLED','Error','Server acknowledged cancellation','cancelled'],
  ['','AbortError','Browser disconnected','unknown'],
  ['INTERNAL_ERROR','Error','Recorded failure','failed'],
  ['','Error','Investigation stream ended before completion','unknown']
]) {
  streamFailure=Object.assign(new Error(message),{code,name});
  await executeInvestigation({question:'Bounded original question'});
  assert.strictEqual(ended.at(-1).status,expected);
  assert.strictEqual(investigationRunActive,false);
  assert.strictEqual(runAbortController,null);
  assert.strictEqual(runProgressTimer,null);
  assert.strictEqual(runBtn.hidden,false);
  assert.strictEqual(stopRunBtn.style.display,'none');
}
assert.strictEqual(dispatched.filter(r=>r.url==='/api/ask/stream').length,4);
assert(dispatched.every(r=>!Object.keys(r.body).some(k=>k.startsWith('clarification_'))),'Ordinary controller POSTs must omit continuation-only fields');
runAbortController={abort(){throw Error('Cancel must not abort the transport');}};
window.activeInvestigationRequestId='';
const before=dispatched.length;
await cancelInvestigationRun();
assert.strictEqual(dispatched.length,before);
assert.strictEqual(trailCancelQueued,true);
assert.strictEqual($('status').closest('.trail-live-status').hidden,false);
assert($('status').textContent.includes('awaiting the server request identity'));
window.activeInvestigationRequestId='actual-request';
await cancelInvestigationRun();
assert.strictEqual(dispatched.at(-1).url,'/api/investigation/cancel');
assert.strictEqual(dispatched.at(-1).body.request_id,'actual-request');
assert.strictEqual(ended.length,4);
assert.strictEqual(trailCancelSent,true);
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
        proc = subprocess.run(["node", "-"], input=harness, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_runtime_ops_summary_endpoint_is_analyst_safe(self) -> None:
        payload = wus.collect_analyst_ops_summary("")
        self.assertIn("connected", payload)
        self.assertIn("connection_state", payload)
        self.assertIn("host", payload)
        self.assertIn("models_loaded", payload)
        self.assertIn("models_loaded_names", payload)
        self.assertIn("gpu_vram_used_gb", payload)
        self.assertIn("gpu_vram_total_gb", payload)
        self.assertIn("gpu_utilization_pct", payload)
        self.assertIn("gpu_metrics_available", payload)
        self.assertIn("cpu_utilization_pct", payload)
        self.assertIn("cpu_metrics_available", payload)
        self.assertIn("compute_target", payload)
        self.assertNotIn("log_source", payload)
        self.assertNotIn("models_installed", payload)

    def test_mcp_layout_exposes_runtime_rail(self) -> None:
        html = wus._mcp_page_body()
        self.assertIn('id="mcp-summary-copy"', html)
        shell = wus.DOCS_SHELL_HTML.format(
            title="MCP",
            body=html,
            nav=wus._global_nav("mcp"),
            onboarding_user="",
            onboarding_role="analyst",
            onboarding_modal="",
            app_version=wus.APP_VERSION_LABEL,
            runtime_rail_styles=wus._runtime_rail_stylesheet(),
            runtime_rail=wus._runtime_rail_html(),
            runtime_rail_script=wus._runtime_rail_script(show_ops_link=False),
            rail_interaction_script=wus._rail_interaction_script(),
        )
        self.assertIn('class="runtime-rail"', shell)
        self.assertIn('id="runtime-journey"', shell)

    def test_mcp_layout_wires_runtime_rail_journey_during_runs(self) -> None:
        html = wus._mcp_page_body()
        rail = wus._runtime_rail_script(show_ops_link=False)
        self.assertIn('/api/mcp/chat/stream', html)
        self.assertIn('mcpStageHandler', html)
        self.assertIn('finalizeMcpRuntimeRail', html)
        self.assertIn('handleAskStreamStage', html)
        self.assertNotIn('updateRuntimeRailFromProgress', html)
        self.assertIn('completeRuntimeRailJourneyFromWorkflow', rail)
        self.assertIn('hydrateRuntimeRailJourneyTimings', rail)
        self.assertIn('renderJourneyTimes', rail)
        self.assertIn('formatStageSeconds', rail)
        self.assertIn('runtime-journey-step-time', wus._runtime_rail_html())
        self.assertIn('window.consumeAskStream = consumeAskStream', rail)
        self.assertIn('parseSseBuffer', rail)
        self.assertIn("context: 'MCP'", html)

    def test_runtime_rail_clears_previous_journey_state_on_each_run(self) -> None:
        rail = wus._runtime_rail_script(show_ops_link=False)
        start = rail.index("function onRunStart()")
        end = rail.index("function onRunEnd(", start)
        run_start = rail[start:end]
        for reset in (
            "completedThrough = -1;",
            "playbookCompletedThrough = -1;",
            "packagingWallStart = 0;",
            "skippedNodes.clear();",
            "skippedPlaybookNodes.clear();",
            "completedNodes.clear();",
            "resetJourneyTimings();",
            "clearWriterPath();",
        ):
            self.assertIn(reset, run_start)

    def test_investigation_run_fallback_wires_stage_handler(self) -> None:
        html = wus._investigation_page_html({"role": "analyst"})
        self.assertIn('handleAskStreamStage', html)
        self.assertNotIn('consumeAskStream(resp, () => {})', html)

    def test_investigation_layout_collapses_advanced_review_sections_by_default(self) -> None:
        page = _PageElements(wus.APP_HTML)
        dialogs = [attrs for tag, attrs in page.elements if tag == "dialog"]
        self.assertEqual({attrs["id"] for attrs in dialogs}, {"investigation-settings", "investigation-details"})
        self.assertTrue(all("open" not in attrs for attrs in dialogs))
        self.assertIn("Actual model calls", wus.APP_HTML)
        self.assertIn("Public result JSON", wus.APP_HTML)
        self.assertIn("Open raw diagnostic evidence (operations access)", wus.APP_HTML)
        self.assertNotIn("Raw Result JSON", wus.APP_HTML)
        self.assertIn("Configured assignments (not proof of calls)", wus.APP_HTML)
        self.assertNotIn('id="continue-btn"', wus.APP_HTML)

    def test_investigation_progress_uses_streaming_and_indeterminate_copy(self) -> None:
        html = wus.APP_HTML
        self.assertIn("/api/ask/stream", html)
        self.assertIn("consumeAskStream", html)
        self.assertIn("Waiting for the first server activity event", html)
        progress = _investigation_function("refreshRunningUi")
        self.assertIn("runProgressStageInfo", progress)
        self.assertIn("performance.now()", progress)
        self.assertNotIn("progress_pct", progress)
        self.assertNotIn("runProgressValue", progress)
        self.assertNotIn("renderDecisionPlaceholder", progress)
        self.assertNotIn("runProgressValue + 0.08", html)
        self.assertNotIn("runProgressValue < 96", html)

    def test_global_nav_renders_icon_rail_with_flyout(self) -> None:
        nav = wus._global_nav("investigation")
        self.assertIn('class="sidebar-rail"', nav)
        self.assertIn('class="rail-logo"', nav)
        self.assertEqual(nav.count('data-legion-orb '), 1)
        self.assertIn('data-orb-mode="activity"', nav)
        self.assertEqual(wus._legion_brand_header(), '')
        self.assertNotIn("A.S.", nav)
        self.assertIn('class="rail-item active"', nav)
        self.assertIn('rail-item-flyout', nav)
        self.assertIn('class="rail-flyout"', nav)
        self.assertIn('LangGraph Graph', nav)
        self.assertNotIn('class="topnav"', nav)

    def test_global_nav_separates_settings_from_control_center(self) -> None:
        nav = wus._global_nav("settings", role="admin", active_href="/configure")
        control_trigger = nav.index('aria-label="Control Center"')
        settings_trigger = nav.index('aria-label="Settings"')
        control_start = nav.rfind('<div class="rail-item', 0, control_trigger)
        settings_start = nav.rfind('<div class="rail-item', 0, settings_trigger)
        control_section = nav[control_start:settings_start]
        settings_section = nav[settings_start:]

        for href in (
            "/architecture",
            "/langgraph-graph",
            "/docs",
            "/admin/ollama-ops",
            "/cases",
            "/learning",
            "/spl-assets",
        ):
            self.assertIn(f'href="{href}"', control_section)
        self.assertNotIn('href="/configure"', control_section)
        self.assertNotIn('href="/users"', control_section)
        self.assertIn('aria-label="Settings"', settings_section)
        self.assertIn('class="rail-flyout-label">Settings</div>', settings_section)
        settings_links = [
            attrs["href"] for tag, attrs in _PageElements(settings_section).elements
            if tag == "a" and attrs.get("role") == "menuitem"
        ]
        self.assertEqual(settings_links, ["/configure", "/configure?section=synthetic", "/users"])
        self.assertNotIn('href="/configure?section=synthetic"', control_section)
        self.assertIn('Endpoints, models, validation', settings_section)
        synthetic_row = settings_section.split('href="/configure?section=synthetic"', 1)[1].split("</a>", 1)[0]
        self.assertIn(">Synthetic Data<", synthetic_row)
        self.assertIn(">Splunk HEC and lab ingestion<", synthetic_row)
        self.assertIn(wus._RAIL_DESTINATION_ICONS["/synthetic-data"], synthetic_row)
        self.assertIn('Local users and audit trail', settings_section)
        self.assertIn(wus._RAIL_ICONS["settings"], settings_section)
        self.assertIn('class="rail-item rail-item-flyout active" data-rail-section="settings"', settings_section)
        self.assertIn('class="rail-flyout-item active" href="/configure"', settings_section)
        self.assertIn('aria-current="page"', settings_section)

    def test_flyout_destinations_use_distinct_purpose_built_icons(self) -> None:
        expected_routes = {
            "/architecture",
            "/langgraph-graph",
            "/docs",
            "/admin/ollama-ops",
            "/cases",
            "/learning",
            "/spl-assets",
            "/configure",
            "/users",
            "/model-lab",
            "/synthetic-data",
        }
        self.assertEqual(set(wus._RAIL_DESTINATION_ICONS), expected_routes)
        self.assertEqual(len(set(wus._RAIL_DESTINATION_ICONS.values())), len(expected_routes))
        for route, icon in wus._RAIL_DESTINATION_ICONS.items():
            with self.subTest(route=route):
                self.assertIn('class="rail-svg"', icon)
                self.assertIn('stroke="currentColor"', icon)

        nav = wus._global_nav("control", role="admin", active_href="/architecture")
        self.assertNotIn('<span class="rail-flyout-item-icon" aria-hidden="true"></span>', nav)
        for tag, attrs in _PageElements(nav).elements:
            if tag == "a" and attrs.get("role") == "menuitem":
                href = attrs["href"]
                icon = wus._RAIL_DESTINATION_ICONS["/synthetic-data" if href == "/configure?section=synthetic" else href]
                self.assertIn(icon, nav)

    def test_global_nav_filters_destinations_by_role(self) -> None:
        analyst_nav = wus._global_nav("control", role="analyst", active_href="/architecture")
        ops_nav = wus._global_nav("settings", role="ops", active_href="/configure?section=synthetic")
        admin_nav = wus._global_nav("settings", role="admin", active_href="/users")

        self.assertIn('href="/architecture"', analyst_nav)
        self.assertIn('href="/cases"', analyst_nav)
        self.assertIn('class="rail-item rail-item-flyout active" data-rail-section="control"', analyst_nav)
        self.assertIn('class="rail-flyout-item active" href="/architecture"', analyst_nav)
        self.assertNotIn('href="/admin/ollama-ops"', analyst_nav)
        self.assertNotIn('href="/learning"', analyst_nav)
        self.assertNotIn('href="/spl-assets"', analyst_nav)
        self.assertNotIn('aria-label="Settings"', analyst_nav)
        self.assertNotIn('href="/configure?section=synthetic"', analyst_nav)
        self.assertIn('href="/configure"', ops_nav)
        current = [attrs["href"] for tag, attrs in _PageElements(ops_nav).elements
                   if tag == "a" and attrs.get("aria-current") == "page"]
        self.assertEqual(current, ["/configure?section=synthetic"])
        self.assertNotIn('href="/users"', ops_nav)
        self.assertIn('href="/users"', admin_nav)

    def test_rail_flyout_interactions_cover_pointer_click_and_keyboard(self) -> None:
        script = wus._rail_interaction_script()
        self.assertIn("addEventListener('pointerenter'", script)
        self.assertIn("trigger.addEventListener('click'", script)
        self.assertIn("trigger.addEventListener('focus'", script)
        self.assertIn("event.key === 'Escape'", script)
        self.assertIn("event.key === 'ArrowDown'", script)
        self.assertIn("document.addEventListener('pointerdown'", script)
        self.assertIn("setAttribute('aria-expanded'", script)

    def test_control_center_pages_have_no_persistent_secondary_navigation(self) -> None:
        pages = [
            ("Architecture", wus._architecture_page_body(), "control", "/architecture"),
            ("Configuration", wus._configure_page_body_rendered(), "settings", "/configure"),
        ]
        for title, page_body, section, active_href in pages:
            shell = wus.DOCS_SHELL_HTML.format(
                title=title,
                body=page_body,
                nav=wus._global_nav(section, role="admin", active_href=active_href),
                onboarding_user="admin",
                onboarding_role="admin",
                onboarding_modal="",
                app_version=wus.APP_VERSION_LABEL,
                runtime_rail_styles=wus._runtime_rail_stylesheet(),
                runtime_rail=wus._runtime_rail_html(),
                runtime_rail_script=wus._runtime_rail_script(show_ops_link=True),
                rail_interaction_script=wus._rail_interaction_script(),
            )
            with self.subTest(page=title):
                self.assertNotIn('class="control-center-shell"', shell)
                self.assertNotIn('class="control-pane"', shell)
                self.assertNotIn('.control-center-shell', shell)
                self.assertIn(page_body, shell)

    def test_mcp_layout_associates_answer_results_spl_and_secondary_details(self) -> None:
        page = wus._mcp_page_body()
        self.assertIn('Splunk MCP Chat', page)
        self.assertIn('id="mcp-current-response" class="mcp-response" hidden', page)
        self.assertIn('id="mcp-response-history"', page)
        self.assertLess(page.index('id="mcp-summary-copy"'), page.index('id="mcp-evidence-section"'))
        self.assertLess(page.index('id="mcp-evidence-section"'), page.index('id="mcp-response-spl"'))
        self.assertIn('id="mcp-response-details"', page)
        self.assertIn('Search context and diagnostics', page)
        self.assertNotIn('data-mcp-tab=', page)
        self.assertNotIn('showUserBubble(MCP_DEFAULT_QUESTION)', page)
        for identity in ['mcp-question', 'mcp-send', 'mcp-stop', 'mcp-spl-copy',
                         'mcp-download-csv', 'mcp-run-strip', 'mcp-user-bubble',
                         'mcp-writer', 'mcp-runtime', 'mcp-rag', 'mcp-json',
                         'mcp-chat', 'mcp-spl-format', 'mcp-spl-history']:
            self.assertIn(f'id="{identity}"', page)
        self.assertIn('LegionMcpResponse.begin(replying && !interveningTurns.childElementCount)', page)
        self.assertIn('LegionMcpResponse.update(data, false, mcpAwaitingReply)', page)
        self.assertIn('class="mcp-composer-bottom"', page)
        self.assertIn(wus.MCP_DEFAULT_QUESTION, page)

    def test_mcp_layout_shows_actual_search_time_window(self) -> None:
        """The SPL tab and answer trust-strip must surface the earliest/latest
        time window actually dispatched to Splunk, distinct from the SPL query
        text itself (time bounds are separate MCP tool args, never inline SPL)."""
        html = wus._mcp_page_body()
        self.assertIn('id="mcp-time-window"', html)
        self.assertIn("stripChip.textContent = window_ ? window_.label : ''", html)
        self.assertIn('id="mcp-spl-time-row"', html)
        self.assertIn('id="mcp-spl-time-window-value"', html)
        self.assertIn('function resolveMcpTimeWindow', html)
        self.assertIn('function updateMcpTimeWindowUI', html)
        self.assertIn('updateMcpTimeWindowUI(data)', html)
        self.assertIn("interpretation?.original_phrase", html)
        self.assertIn("interpretation?.normalized_phrase", html)
        self.assertIn("Normalizations:", html)
        self.assertIn("Week start:", html)
        self.assertIn(
            'Calendar boundary resolved by Splunk using the authenticated MCP search principal timezone.',
            html,
        )
        self.assertIn('id="mcp-save-query-btn"', html)
        self.assertIn('id="mcp-save-query-modal"', html)
        self.assertIn('function openMcpSaveQueryModal', html)
        self.assertIn('function commitMcpSaveQuery', html)
        self.assertNotIn("rawText.split('\n');", html)

    def test_mcp_response_exposes_sanitized_time_interpretation(self) -> None:
        interpretation = {
            "semantic_kind": "named_month",
            "original_phrase": "Februrary 2025",
            "normalized_phrase": "february 2025",
            "earliest": "2025-02-01",
            "latest": "2025-03-01",
            "timezone": "UTC",
            "normalizations": ["month_typo:februrary->february"],
        }
        response = wus._build_mcp_chat_response(
            "events in Februrary 2025",
            {
                "result": {
                    "supported": True,
                    "query_args": {
                        "query": "search index=main | stats count",
                        "earliest_time": "2025-02-01",
                        "latest_time": "2025-03-01",
                    },
                    "analyst_requirement_contract": {"time": interpretation},
                },
                "meta": {},
            },
            lightweight=True,
            packaging_skipped=True,
        )
        self.assertEqual(response["time_interpretation"], interpretation)
        self.assertNotIn("SPLUNK_LAB_BEARER_TOKEN", response["time_interpretation"])

    def test_mcp_response_and_ui_distinguish_semantic_dispositions(self) -> None:
        semantic_disposition = {
            "version": "2.0",
            "disposition": "clarification_required",
            "guardrail_disposition": "pass",
            "hard_blocks": [],
            "recoverable_gaps": [],
            "clarification_reasons": ["MULTI_DATASET_SCOPE_UNRESOLVED"],
        }
        semantic_interpretation = {
            "domains": ["web", "authentication"],
            "activities": ["auth_failure"],
            "relationships": [{"kind": "host_intersection"}],
            "assumptions": [
                "Apache server logons means host authentication on Apache hosts."
            ],
            "statement": "Apache server logons means host authentication on Apache hosts.",
            "status": "clarification_required",
        }
        semantic_clarification = {
            "required": True,
            "question": "Which data source should define the relationship?",
        }
        response = wus._build_mcp_chat_response(
            "Were logons weird on Apache?",
            {
                "result": {
                    "supported": False,
                    "semantic_disposition": semantic_disposition,
                    "semantic_interpretation": semantic_interpretation,
                    "semantic_clarification": semantic_clarification,
                },
                "meta": {},
            },
            lightweight=True,
            packaging_skipped=True,
        )
        self.assertEqual(response["semantic_disposition"], semantic_disposition)
        # Unconfirmed interpretation stays in raw diagnostics, not public facts.
        self.assertEqual(response["semantic_interpretation"], {})
        self.assertEqual(response["semantic_clarification"]["question"], semantic_clarification["question"])
        self.assertEqual(response["semantic_clarification"]["prompt"], semantic_clarification["question"])
        self.assertTrue(response["semantic_clarification"]["required"])
        self.assertEqual(response["query_args"], {})
        self.assertEqual(response["generated_spl"], "")
        self.assertNotIn(semantic_interpretation["statement"], json.dumps(response))
        html = wus._investigation_page_html({"role": "analyst"})
        self.assertIn('id="trail-caution"', html)
        self.assertIn("id=\"trail-clarification-question\"", html)
        self.assertIn("textContent=pending.prompt", html)
        self.assertIn("window.LegionMcpResponse?.execution(data)", html)
        self.assertIn("entry?.label", html)
        self.assertNotIn("No incomplete SPL was executed", html)

    def test_mcp_layout_uses_compact_composer_toggles(self) -> None:
        html = wus._mcp_page_body()
        self.assertIn('id="mcp-pipeline-segment"', html)
        self.assertIn('id="mcp-mode-segment"', html)
        self.assertIn('data-mcp-pipeline="assisted"', html)
        self.assertIn('data-mcp-mode="live"', html)
        segment = re.search(r'\.mcp-segment\s*\{([^}]+)\}', html)
        button = re.search(r'\.mcp-segment-btn\s*\{([^}]+)\}', html)
        self.assertIsNotNone(segment)
        self.assertIsNotNone(button)
        self.assertIn('display: inline-flex', segment.group(1))
        self.assertNotIn('grid-template-columns', segment.group(1))
        self.assertIn('padding: 4px 10px', button.group(1))
        self.assertIn('font-size: 11px', button.group(1))
        self.assertIn('min-height: 0;', button.group(1))

    def test_mcp_layout_exposes_stop_button_and_abort_handler(self) -> None:
        html = wus._mcp_page_body()
        self.assertIn('id="mcp-run-chevron"', html)
        self.assertIn('id="mcp-run-menu"', html)
        self.assertIn('mcp-run-menu-wrap', html)
        self.assertIn('id="mcp-stop"', html)
        self.assertIn('Stop run', html)
        self.assertIn('mcp-run-menu-item', html)
        self.assertRegex(html, r'id="mcp-run-menu"[^>]*>[\s\S]*?id="mcp-stop"')
        self.assertNotRegex(html, r'</div>\s*</div>\s*<button id="mcp-stop"')
        self.assertIn('mcp-stop-spinner', html)
        self.assertIn('is-aborting', html)
        self.assertIn('.mcp-stop-btn.is-aborting .mcp-stop-spinner', html)
        self.assertRegex(html, r'\.mcp-stop-spinner\s*\{[^}]*display:\s*none')
        self.assertIn('cursor: pointer', html)
        self.assertRegex(html, r'id="mcp-stop"[^>]*class="[^"]*mcp-stop-btn')
        self.assertNotIn('.mcp-stop-btn:disabled { opacity: .65; cursor: wait;', html)
        self.assertIn('closeMcpRunMenu', html)
        self.assertIn('toggleMcpRunMenu', html)
        self.assertIn('Running...', html)
        self.assertIn('id="mcp-tab-run-progress"', html)
        self.assertIn('mcpAbortController', html)
        self.assertIn('AbortController', html)
        self.assertIn('AbortError', html)
        self.assertIn('cancelMcpRun', html)
        self.assertIn('syncMcpRunButtons', html)
        self.assertIn('notifyRuntimeRailRunEnd', html)
        self.assertIn('Esc to stop while running', html)

    def test_investigation_layout_exposes_stop_button_and_abort_handler(self) -> None:
        html = wus._investigation_page_html({"role": "analyst"})
        self.assertIn('id="stop-run"', html)
        self.assertIn('invest-stop-spinner', html)
        self.assertIn('is-aborting', html)
        self.assertIn('.invest-stop-btn.is-aborting .invest-stop-spinner', html)
        self.assertNotIn('.invest-stop-btn:disabled {\n      opacity: .65;\n      cursor: wait;', html)
        self.assertIn('runAbortController', html)
        self.assertIn('AbortController', html)
        self.assertIn('AbortError', html)
        self.assertIn('cancelInvestigationRun', html)
        self.assertIn('syncInvestRunButtons', html)
        self.assertIn('invest-stop-btn', html)
        self.assertNotIn('id="cancel-run"', html)

    def test_login_page_uses_centered_modern_shell(self) -> None:
        html = wus.Handler._login_page_body(None)
        self.assertIn('class="login-shell"', html)
        self.assertIn('class="login-wordmark legion-brand-lockup"', html)
        self.assertIn('data-orb-mode="login" aria-hidden="true"', html)
        self.assertIn('<span class="legion-wordmark">Legion</span>', html)
        self.assertNotIn("A.S", html)
        self.assertIn('class="login-btn"', html)
        self.assertIn('name="remember"', html)
        self.assertIn('class="login-remember-input"', html)
        self.assertIn('class="login-toggle-track"', html)
        self.assertIn('class="login-toggle-knob"', html)
        self.assertIn('class="login-remember-label"', html)
        self.assertIn("Remain logged in", html)
        self.assertIn("input:not([type=checkbox])", html)
        self.assertIn("label.login-remember", html)
        self.assertIn("overflow:hidden", html)
        self.assertNotIn("accent-color", html)
        self.assertNotIn("login-remember-switch", html)
        self.assertIn('body:has(.login-shell) .app-shell', html)
        self.assertIn('#49D9F9', html)
        self.assertIn('background:var(--aurora-surface)', html)
        self.assertNotIn('value="admin"', html)
        self.assertNotIn('value="changeme"', html)
        self.assertIn('placeholder="Enter your username"', html)
        self.assertIn('placeholder="Enter your password"', html)
        self.assertIn('label for="login-username"', html)
        self.assertIn('label for="login-password"', html)
        self.assertIn("width:min(440px,92vw);", html)
        self.assertIn("box-sizing:border-box;", html)

    def test_configure_page_exposes_session_status_loader(self) -> None:
        html = wus._configure_page_body_rendered()
        self.assertIn('id="cfg-session-status"', html)
        self.assertIn("/api/session/status", html)
        self.assertIn("cfgLoadSessionStatus", html)

    def test_authenticated_pages_include_sidebar_rail(self) -> None:
        pages = [
            ("configure", wus._configure_page_body_rendered(), "settings"),
            ("mcp", wus._mcp_page_body(), "mcp"),
            ("docs", wus._docs_index_body(), "control"),
            ("ollama", wus._ollama_ops_page_body(), "control"),
            ("learning", wus._learning_page_body(), "control"),
            ("environment", wus._ENV_EXPLORER_PAGE_TEMPLATE.replace("__ENV_DATA__", "{}"), "environment"),
        ]
        for label, body, nav_active in pages:
            shell = wus.DOCS_SHELL_HTML.format(
                title=label,
                body=body,
                nav=wus._global_nav(nav_active),
                onboarding_user="analyst",
                onboarding_role="analyst",
                onboarding_modal="",
                app_version=wus.APP_VERSION_LABEL,
                runtime_rail_styles=wus._runtime_rail_stylesheet(),
                runtime_rail=wus._runtime_rail_html(),
                runtime_rail_script=wus._runtime_rail_script(show_ops_link=False),
                rail_interaction_script=wus._rail_interaction_script(),
            )
            with self.subTest(page=label):
                self.assertIn('class="sidebar-rail"', shell)
                self.assertIn('/brand/legion.css', shell)
                self.assertIn('aria-label="Main navigation"', shell)

    def test_spl_asset_repository_uses_contained_two_column_layout(self) -> None:
        wus.learning_registry_summary = lambda *args, **kwargs: {
            "repository": {
                "records": [
                    {
                        "id": "asset-1",
                        "intent": "linux_auth_failures",
                        "use_when": "Use for Linux failed login questions.",
                        "why": "Grounded in local auth sources.",
                        "query_template": "search index=linux source=/var/log/auth.log | stats count by host user_name src_ip",
                        "required_fields": ["host", "user_name", "src_ip"],
                        "required_sources": ["/var/log/auth.log"],
                        "required_sourcetypes": ["auth.log"],
                        "updated_at": "2026-04-14T20:38:54.466869+00:00",
                        "match_tokens": ["failed", "login", "linux"],
                    }
                ]
            },
            "repository_path": "/tmp/spl_optimization_repository.json",
        }
        wus._load_json_if_exists = lambda *args, **kwargs: {"history_assets": []}
        html = wus._spl_asset_repository_page_body()
        self.assertIn('grid-template-columns:minmax(320px,420px) minmax(0,1fr)', html)
        self.assertIn('class="splrepo-side-rail"', html)
        self.assertIn('class="splrepo-spotlight-title-block"', html)
        self.assertIn('class="splrepo-metric splrepo-metric-active splrepo-spotlight-pill"', html)
        self.assertIn('class="splrepo-review-surface"', html)
        self.assertIn('class="splrepo-pattern-preview"', html)
        self.assertIn('class="btn-secondary splrepo-row-toggle"', html)
        self.assertIn('class="splrepo-detail-row"', html)
        self.assertIn('class="splrepo-code-block"', html)
        self.assertIn('.splrepo-row-toggle::before', html)
        self.assertIn('.splrepo-row-toggle[aria-expanded="true"]', html)
        self.assertIn('<colgroup>', html)
        self.assertNotIn('class="splrepo-table-scroll"', html)
        self.assertNotIn('scrollbar-gutter:stable both-edges', html)
        self.assertNotIn('overscroll-behavior:contain', html)
        self.assertNotIn('.splrepo-main{display:grid;gap:16px;order:2;min-width:0;}', html)
        self.assertNotIn('.splrepo-side{display:grid;gap:16px;order:1;position:sticky;top:88px;align-self:start;min-width:0;}', html)

    def test_investigation_stage_sse_payload_includes_phase_and_duration(self) -> None:
        payload = wus._investigation_stage_sse_payload(
            "planner",
            24,
            "Planning investigation approach...",
            "Planning",
            source="llm_assisted",
            phase="complete",
            duration_ms=160000,
        )
        self.assertEqual(payload["node"], "planner")
        self.assertEqual(payload["phase"], "complete")
        self.assertEqual(payload["duration_ms"], 160000)
        self.assertEqual(payload["status"], "complete")

    def test_playbook_receipt_is_optional_and_safe_inside_existing_stage_event(self) -> None:
        args = ("writer", 0, "Observed graph boundary", "LangGraph")
        old = wus._investigation_stage_sse_payload(*args, source="llm_assisted")
        self.assertNotIn("observation", old)
        new = wus._investigation_stage_sse_payload(*args, source="llm_assisted", observation={
            "id": "run:1", "run_id": "run", "sequence": 1, "kind": "node",
            "node": "writer", "phase": "enter", "confirmed": True,
            "state": {"password": "private", "reasoning": "private"},
        })
        self.assertEqual({k: v for k, v in new.items() if k not in {"observation", "title", "label"}},
                         {k: v for k, v in old.items() if k not in {"title", "label"}})
        self.assertEqual(new["label"], "Build SPL · in progress")
        self.assertEqual(new["observation"]["node"], "writer")
        self.assertNotIn("private", json.dumps(new))


    def test_observed_progress_names_actions_without_inventing_dispatch(self) -> None:
        def event(node, kind="node", phase="enter", **extra):
            return wus._investigation_stage_sse_payload(node, 0, "Observed graph boundary", "LangGraph",
                source="multi_model", observation={"kind": kind, "node": node,
                "phase": phase, "confirmed": True, **extra})
        self.assertEqual(event("discovery_step")["label"], "Test source evidence · in progress")
        self.assertEqual(event("writer", phase="complete")["label"], "Build SPL · complete")
        self.assertEqual(event("security_review", phase="cancelled")["label"], "Security review · cancelled")
        routed = event("route_after_guardrail", kind="route", phase="selected", target="planner")
        self.assertEqual(routed["label"], "Next: Plan")
        self.assertNotIn("model call", routed["label"])
        self.assertNotIn("search dispatched", event("run_tool")["label"])
        self.assertEqual(event("unregistered_node")["label"], "Observed graph boundary")


class InvestigationTrailContractTests(unittest.TestCase):
    def test_python_definitions_and_non_template_assignments_match_migration_baseline(self) -> None:
        baseline = os.environ.get("LEGION_UI_BASELINE", "")
        if not baseline:
            self.skipTest("Set LEGION_UI_BASELINE for the migration preservation audit.")
        before = ast.parse(Path(baseline).read_text())
        current = ast.parse((Path(__file__).resolve().parents[1] / "web_ui_server.py").read_text())

        def definitions(tree: ast.Module) -> dict[str, str]:
            return {node.name: ast.dump(node, include_attributes=False) for node in tree.body
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}

        def assignments(tree: ast.Module) -> dict[str, str]:
            rows = {}
            for node in tree.body:
                if isinstance(node, ast.Assign):
                    name = ",".join(ast.unparse(target) for target in node.targets)
                elif isinstance(node, ast.AnnAssign):
                    name = ast.unparse(node.target)
                else:
                    continue
                if name != "APP_HTML":
                    rows[name] = ast.dump(node, include_attributes=False)
            return rows

        old_defs, new_defs = definitions(before), definitions(current)
        self.assertGreater(len(old_defs), 200)
        self.assertEqual(set(new_defs), set(old_defs))
        self.assertEqual([name for name in old_defs if old_defs[name] != new_defs[name]], [])
        old_values, new_values = assignments(before), assignments(current)
        self.assertGreater(len(old_values), 80)
        self.assertEqual(set(new_values), set(old_values))
        old_values.pop("LEGION_PUBLIC_ASSETS")
        new_values.pop("LEGION_PUBLIC_ASSETS")
        self.assertEqual([name for name in old_values if old_values[name] != new_values[name]], [])

        def public_assets(tree: ast.Module) -> dict[str, str]:
            node = next(node for node in tree.body if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "LEGION_PUBLIC_ASSETS"
                                for target in node.targets))
            return ast.literal_eval(node.value)

        old_assets, new_assets = public_assets(before), public_assets(current)
        self.assertEqual(set(new_assets), set(old_assets) | set(_TRAIL_PUBLIC_ASSETS))
        self.assertEqual({name: new_assets[name] for name in old_assets}, old_assets)
        self.assertEqual({name: value for name, value in new_assets.items() if name not in old_assets},
                         _TRAIL_PUBLIC_ASSETS)
        old_imports = [ast.dump(node, include_attributes=False) for node in before.body
                       if isinstance(node, (ast.Import, ast.ImportFrom))]
        new_imports = [ast.dump(node, include_attributes=False) for node in current.body
                       if isinstance(node, (ast.Import, ast.ImportFrom))]
        self.assertEqual(new_imports, old_imports)

    def test_public_trail_assets_are_served_by_exact_allowlist_without_opening_protected_paths(self) -> None:
        def dispatch(path: str, *, authenticated: bool = True):
            handler = object.__new__(wus.Handler)
            handler.path = path
            handler.wfile = io.BytesIO()
            handler.send_response = mock.Mock()
            handler.send_header = mock.Mock()
            handler.end_headers = mock.Mock()
            handler.send_error = mock.Mock()
            handler._require_auth = mock.Mock(return_value=authenticated)
            with mock.patch.object(wus, "_first_run_setup_required", return_value=False):
                handler.do_GET()
            return handler

        for filename, content_type in _TRAIL_PUBLIC_ASSETS.items():
            with self.subTest(asset=filename):
                handler = dispatch(f"/brand/{filename}?v=fixture", authenticated=False)
                body = (wus.LEGION_BRAND_DIR / filename).read_bytes()
                handler.send_response.assert_called_once_with(200)
                handler.send_error.assert_not_called()
                handler.send_header.assert_any_call("Content-Type", content_type)
                handler.send_header.assert_any_call("Content-Length", str(len(body)))
                self.assertEqual(handler.wfile.getvalue(), body)
                handler.end_headers.assert_called_once_with()
                handler._require_auth.assert_not_called()

        for path in ("/brand/not-registered.js", "/brand/../config/ui.env",
                     "/brand/%2e%2e/config/ui.env", "/brand/..%2Finvestigation-trail.js",
                     "/brand/legion.css/../investigation-trail.js", "/brand//investigation-trail.js",
                     "/brand/investigation-trail.js/extra"):
            with self.subTest(rejected=path), mock.patch.object(
                    Path, "read_bytes", side_effect=AssertionError("An unregistered asset must not read a file.")):
                handler = dispatch(path)
                handler.send_response.assert_not_called()
                handler.send_error.assert_called_once_with(404, "Not Found")
                handler._require_auth.assert_called_once_with(api_mode=False)
                self.assertEqual(handler.wfile.getvalue(), b"")

        for path, api_mode in (("/investigation", False), ("/api/case-node?case_id=fixture", True)):
            with self.subTest(protected=path), mock.patch.object(
                    Path, "read_bytes", side_effect=AssertionError("An unauthenticated route must not read a file.")):
                handler = dispatch(path, authenticated=False)
                handler._require_auth.assert_called_once_with(api_mode=api_mode)
                handler.send_response.assert_not_called()
                handler.send_error.assert_not_called()
                self.assertEqual(handler.wfile.getvalue(), b"")

    def test_trail_has_unique_ids_one_composer_and_five_connected_tabs(self) -> None:
        page = _PageElements(wus._investigation_page_html({"role": "analyst"}))
        counts = Counter(attrs["id"] for _, attrs in page.elements if attrs.get("id"))
        self.assertEqual({key: count for key, count in counts.items() if count > 1}, {})
        for element_id in ("question", "run", "stop-run", "summary", "spl-query", "spl-results",
                           "pipeline", "maxsteps", "session", "artifact", "invest-demo-mode"):
            self.assertEqual(counts[element_id], 1, element_id)
        questions = [(tag, attrs) for tag, attrs in page.elements if attrs.get("id") == "question"]
        self.assertEqual(questions[0][0], "textarea")
        tabs = [attrs for tag, attrs in page.elements if attrs.get("role") == "tab"]
        self.assertEqual([attrs.get("data-workspace-tab") for attrs in tabs],
                         ["findings", "evidence", "spl", "history", "playbook"])
        self.assertEqual(sum(attrs.get("aria-selected") == "true" for attrs in tabs), 1)
        panels = {attrs["id"]: attrs for _, attrs in page.elements if attrs.get("role") == "tabpanel"}
        for tab in tabs:
            self.assertIn(tab["aria-controls"], panels)
            self.assertEqual(panels[tab["aria-controls"]]["aria-labelledby"], tab["id"])
        self.assertEqual(sum("data-legion-orb" in attrs for _, attrs in page.elements), 1)
        self.assertNotIn("continue-btn", counts)
        self.assertNotIn("selected-followup-run", counts)

    def test_one_controller_dispatch_and_passive_saved_restore(self) -> None:
        html = wus.APP_HTML
        self.assertEqual(len(re.findall(r"async function executeInvestigation\(", html)), 1)
        self.assertEqual(len(re.findall(r"legionActivityFetch\('/api/ask/stream'", html)), 1)
        execute = _investigation_function("executeInvestigation")
        self.assertIn("if(investigationRunActive)", execute)
        for field in ("case_id", "parent_node_id", "pivot_context", "pivot_candidate",
                      "continuation_state", "approved_deeper_investigation"):
            self.assertIn(field, execute)
        cancel = _investigation_function("cancelInvestigationRun")
        self.assertIn("/api/investigation/cancel", cancel)
        self.assertIn("request_id:id", cancel)
        self.assertNotIn(".abort(", cancel)
        restore = _investigation_function("loadCaseNode")
        self.assertIn("/api/case-node?", restore)
        self.assertIn("guard.isCurrent", restore)
        self.assertIn("context.case_id!==cid||context.node_id!==nid", restore)
        self.assertNotIn("method:'POST'", restore)
        self.assertNotIn("lastAskResult=", restore)
        self.assertNotIn("renderTrailResult(", restore)
        for obsolete in ("renderModelDecisions", "renderPivotCards", "renderDecisionPlaceholder",
                         "stopRunProgress", "timelineCardHtml", "syncDrawerMirrors"):
            self.assertNotRegex(html, rf"\bfunction {obsolete}\(")
        self.assertIn("window.runInvestigationSafe=trailSubmit", html)

    def test_selected_spl_bounds_and_link_use_recorded_turn_without_mutating_it(self) -> None:
        from copy import deepcopy
        import hashlib
        from public_result_projection import project_public_result

        def recorded(turn_id, earliest, latest, effective_earliest, effective_latest):
            query = (f'search index=fixture note="{turn_id} & + ? | quoted" '
                     f'earliest={earliest} latest={latest} | stats count')
            executed = (f'search index=fixture note="{turn_id} & + ? | quoted" '
                        f'earliest={effective_earliest} latest={effective_latest} | stats count')
            return {
                'question': f'Question {turn_id}', 'selected_tool': 'splunk_run_query',
                'supported': True, 'execution_status': 'complete', 'results_complete': True,
                'outcome': {'success': True, 'label': 'Complete'},
                'generated_spl': 'search index=older_proposal',
                'query_args': {'query': query, 'earliest_time': earliest, 'latest_time': latest},
                'selected_spl_details': [{'query': query, 'rows_returned': 1}], 'rows_returned': 1,
                'spl_results_preview': [{'id': turn_id}],
                'splunk_search_url_base': 'https://splunk.fixture/en-US/app/security/search',
                'graph_checkpoint': {'version': '1.0', 'persistent': True,
                                     'request_anchor_epoch': int(effective_latest)},
                'actual_mcp_dispatches': {'total_dispatched': 1, 'retained': 1, 'dropped': 0,
                    'calls': [{'tool': 'splunk_run_query', 'purpose': 'candidate_answer_search',
                        'query_sha256': hashlib.sha256(executed.encode()).hexdigest(),
                        'earliest_time': effective_earliest, 'latest_time': effective_latest,
                        'response_received': True, 'status': 'completed'}]},
            }

        raw_a = recorded('A', '1725000000', '1725003600', '1725000000', '1725003600')
        raw_b = recorded('B', '-2d', 'now', '1792642827', '1792815627')
        unknown = deepcopy(raw_b)
        unknown.pop('graph_checkpoint')
        unknown.pop('actual_mcp_dispatches')
        raw = {'a': raw_a, 'b': raw_b, 'unknown': unknown}
        original = deepcopy(raw)
        fixtures = {key: project_public_result(value) for key, value in raw.items()}
        self.assertEqual(raw, original)
        for key in ('a', 'b'):
            self.assertEqual(fixtures[key]['execution_reproduction']['status'], 'available')
            self.assertEqual(fixtures[key]['query_args'], raw[key]['query_args'])
        self.assertEqual(fixtures['unknown']['execution_reproduction']['status'], 'unavailable')
        self.assertNotIn('executed_query_args', fixtures['unknown'])

        helper = (Path(__file__).resolve().parents[2] / "assets/legion/mcp-response.js").read_text()
        harness = _TRAIL_DOM_HARNESS
        harness += "new Function('window','document','location'," + json.dumps(helper) + ")(window,document,{href:'http://fixture/investigation',origin:'http://fixture'});\n"
        for name in ("extractExecutedSPL", "renderPublicRuntimeFacts", "renderContinuationControls",
                     "renderTrailResult"):
            harness += _investigation_function(name) + "\n"
        harness += "const {a,b,unknown}=" + json.dumps(fixtures) + ";\n"
        harness += r"""
for(const r of [a,b,a,unknown,b]) {
 const original=JSON.stringify(r);
 renderTrailResult(r,{historical:r===a});
 assert.strictEqual(lastAskResult,r);
 assert.strictEqual(JSON.stringify(r),original);
 if(r===unknown) {
  assert.strictEqual($('spl-link').hidden,true);
  assert(!$('spl-link').attrs.href);
  assert.strictEqual($('trail-spl-link-reason').textContent,r.execution_reproduction.reason);
  assert.strictEqual($('spl-meta-strip').textContent,'Recorded time bounds unavailable.');
  assert.strictEqual($('spl-query').textContent,r.query_args.query);
  assert.strictEqual($('trail-spl-title').textContent,'Recorded SPL · execution unverified');
  continue;
 }
 assert.strictEqual($('spl-query').textContent,window.LegionMcpResponse.displaySpl(r.executed_query_args.query));
 const link=new URL($('spl-link').attrs.href);
 assert.strictEqual(link.searchParams.get('q'),r.executed_query_args.query);
 assert.strictEqual(link.searchParams.get('earliest'),r.executed_query_args.earliest_time);
 assert.strictEqual(link.searchParams.get('latest'),r.executed_query_args.latest_time);
 assert.strictEqual($('spl-link').hidden,false);
}
assert.strictEqual(b.query_args.earliest_time,'-2d');
assert.strictEqual(b.query_args.latest_time,'now');
assert(b.query_args.query.includes('earliest=-2d latest=now'));
assert(b.executed_query_args.query.includes('earliest=1792642827 latest=1792815627'));
for(const repair of [false,true]) {
 const r={question:'Unexecuted proposal',selected_tool:'splunk_run_query',supported:false,
   execution_status:'not_executed',candidate_repair_needed:repair,candidate_display_allowed:true,
   generated_spl:'search index=fixture | head 5',outcome:{success:false,code:'not_executed'},
   query_args:{},splunk_search_url_base:a.splunk_search_url_base};
 renderTrailResult(r,{});
 assert.strictEqual($('spl-link').hidden,true);
 assert(!$('spl-link').attrs.href);
 assert($('trail-spl-title').textContent.startsWith(repair?'Rejected SPL':'Proposed SPL'));
 assert.strictEqual($('spl-query').textContent,r.generated_spl);
}
"""
        proc = subprocess.run(["node", "-"], input=harness, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class WebUiSessionBehaviorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._old_ui_env_path = wus.UI_ENV_PATH
        self._old_sessions = dict(wus.SESSIONS)
        wus.UI_ENV_PATH = Path(self._tmpdir.name) / "ui.env"
        wus.SESSIONS.clear()

    def tearDown(self) -> None:
        wus.UI_ENV_PATH = self._old_ui_env_path
        wus.SESSIONS.clear()
        wus.SESSIONS.update(self._old_sessions)
        self._tmpdir.cleanup()

    def test_default_session_timeout_is_sixty_minutes(self) -> None:
        self.assertEqual(wus._session_timeout_minutes(), 60)
        self.assertEqual(wus._session_timeout_seconds(), 3600)

    def test_sliding_expiration_extends_active_session(self) -> None:
        token = wus._create_session("analyst1", "analyst", remember=False)
        with wus.SESSIONS_LOCK:
            original_expires = int(wus.SESSIONS[token]["expires"])
        time.sleep(1)
        session = wus._get_session(token, touch=True)
        self.assertIsNotNone(session)
        with wus.SESSIONS_LOCK:
            refreshed_expires = int(wus.SESSIONS[token]["expires"])
        self.assertGreater(refreshed_expires, original_expires)

    def test_remember_session_uses_longer_timeout(self) -> None:
        with mock.patch.object(wus, "get_soc_ui_session_remember_timeout_min", return_value="120"):
            self.assertEqual(wus._session_timeout_minutes(remember=True), 120)

    def test_session_status_payload_includes_expiry_fields(self) -> None:
        token = wus._create_session("ops1", "ops", remember=True)
        session = wus._get_session(token)
        self.assertIsNotNone(session)
        payload = wus._session_status_payload(session or {})
        self.assertEqual(payload["username"], "ops1")
        self.assertTrue(payload["remember"])
        self.assertGreater(payload["expires_in_seconds"], 0)

class TerminalAnswerPresentationTests(unittest.TestCase):
    def test_public_mapping_empty_states_do_not_claim_raw_proposals_never_existed(self) -> None:
        html = wus._investigation_page_html({"role": "analyst"})
        self.assertIn('/brand/investigation-view.js?', html)
        renderer = (Path(__file__).resolve().parents[2] / "assets/legion/investigation-view.js").read_text()
        self.assertIn("This saved result has no structured ATT&CK assessment.", renderer)
        self.assertIn("Open raw diagnostic evidence (operations access)", html)
        self.assertNotIn("No ATT&CK mapping was produced", html)
        self.assertNotIn("No ATT&CK mapping was derived", html)
        self.assertNotIn("No ATT&CK tags were saved", html)

    def test_actual_terminal_renderer_replaces_running_and_does_not_invent_empty_search(self) -> None:
        helper = (Path(__file__).resolve().parents[2] / "assets/legion/mcp-response.js").read_text()
        harness = _TRAIL_DOM_HARNESS
        harness += "new Function('window','document','location'," + json.dumps(helper) + ")(window,document,{href:'http://fixture/investigation',origin:'http://fixture'});\n"
        view = (Path(__file__).resolve().parents[2] / "assets/legion/investigation-view.js").read_text()
        harness += "new Function('window'," + json.dumps(view) + ")(window);\n"
        harness += "window.LegionInvestigationView={...window.LegionInvestigationView,render(){},renderCoverage(){}}; const trailOpenEvidence=()=>{};\n"
        for name in ("extractExecutedSPL", "renderPublicRuntimeFacts", "renderContinuationControls",
                     "renderTrailResult", "trailBoundLabel", "trailStatus", "trailSyncView"):
            harness += _investigation_function(name) + "\n"
        harness += r"""
for(const [status,complete,success,label] of [
 ['not_executed',false,false,'Clarification needed'],
 ['not_executed',false,false,'Request refused'],
 ['failed',false,false,'Search failed'],
 ['incomplete',false,false,'Incomplete results'],
 ['cancelled',false,false,'Cancelled'],
 ['complete',true,true,'Complete (0 result rows)'],
 ['complete',undefined,false,'Outcome unverified']
]) {
 const result={execution_status:status,results_complete:complete,supported:success,rows_returned:0,
   spl_results_preview:[],query_args:{},question:'Original question',outcome:{success,label},
   summary:'Recorded terminal explanation',summary_presentation:{label:'Factual result summary'}};
 selectedEntry={key:status+label,question:'Original question',result,status:success?'completed':status,label,settings:{mode:'live'}};
 $('summary').textContent=result.summary;$('answer-decision-pill').textContent='Running';
 trailRenderedVersion='';trailSyncView();
 assert.strictEqual($('answer-decision-pill').textContent,label);
 assert.strictEqual($('brief-supported').textContent,label);
 assert.strictEqual($('summary').textContent,result.summary);
 assert.strictEqual($('copy-spl').disabled,true);
 assert.strictEqual($('spl-link').hidden,true);
 assert.strictEqual($('trail-spl-title').textContent,'No recorded SPL');
 assert.strictEqual($('spl-results').textContent,'[]');
 if(success)assert.match($('trail-caution').textContent,/(?:does|do) not establish that the activity is absent/);
 else if(status!=='complete')assert(!$('trail-caution').textContent.includes('completed search'));
}
selectedEntry={key:'scope',question:'Saved scope',status:'completed',label:'Complete',settings:{mode:'live'},
 result:{outcome:{success:true,label:'Complete'},rows_returned:1,execution_status:'complete',results_complete:true,
   mode:{effective_mode:'demo',requested_mode:'demo'},query_args:{},summary:'Recorded historical answer'}};
trailRenderedVersion='';trailSyncView();
assert.strictEqual($('invest-mode-badge').textContent,'Historical Dataset (BOTSv3)');
selectedEntry={key:'save-refresh',question:'Recorded search',status:'completed',label:'Complete',settings:{mode:'live'},
 result:{supported:true,selected_tool:'splunk_run_query',execution_status:'complete',results_complete:true,
   outcome:{success:true,label:'Complete'},rows_returned:1,
   query_args:{query:'search index=fixture | stats count',earliest_time:'1725000000',latest_time:'1725003600'}}};
investigationRunActive=true;trailSyncView();
assert.strictEqual($('drawer-save-query-btn').disabled,true);
const savedVersion=trailRenderedVersion;
investigationRunActive=false;trailSyncView();
assert.strictEqual(trailRenderedVersion,savedVersion);
assert.strictEqual($('drawer-save-query-btn').disabled,false);
assert.strictEqual($('invest-mode-copy').textContent,window.LegionInvestigationView.readableTimeRange({earliest_time:'1725000000',latest_time:'1725003600'}));
assert(!$('invest-mode-copy').textContent.includes('1725000000'));
selectedEntry={key:'answered-parent',question:'Original authentication question',status:'clarification',
 label:'Clarification needed',clarificationConsumed:true,settings:{mode:'live'},
 result:{supported:false,execution_status:'not_executed',semantic_clarification:{required:true,prompt:'Which source?'},
 outcome:{code:'clarification',label:'Clarification needed',success:false}}};
trailSyncView();
assert.strictEqual($('status').textContent,'Clarification answered');
assert.strictEqual($('brief-supported').textContent,'Clarification answered');
selectedEntry={key:'answered-child',question:'Original authentication question',status:'completed',
 label:'Complete (0 result rows)',settings:{mode:'live'},result:{supported:true,execution_status:'complete',
 results_complete:true,rows_returned:0,outcome:{code:'complete',label:'Complete (0 result rows)',success:true}}};
trailSyncView();
assert.strictEqual($('status').textContent,'Complete (0 result rows)');
selectedEntry=null;trailSyncView();
assert.strictEqual($('status').textContent,'');
assert.strictEqual($('brief-supported').textContent,'Ready');
selectedEntry={key:'input-error',question:'Show failed authentication activity in the last 24 hours',
 status:'failed',label:'Request needs attention',settings:{mode:'live'},message:'Reopen the pending clarification.',
 diagnostics:{code:'REQUEST_AMBIGUOUS'},caseId:'case',parentNodeId:'pending-step'};
trailRenderedVersion='';trailSyncView();
assert.strictEqual($('trail-question').textContent,selectedEntry.question);
assert.strictEqual($('trail-terminal-step').hidden,true);
assert.strictEqual($('trail-notice').hidden,true);
assert.strictEqual($('trail-input-error').hidden,false);
assert.strictEqual($('trail-input-error-text').textContent,selectedEntry.message);
assert.strictEqual($('question').getAttribute('aria-invalid'),'true');
assert.strictEqual($('trail-reopen-clarification').getAttribute('href'),'/?case_id=case&node_id=pending-step');
trailStatus('SPL copied.');
assert.strictEqual($('status').closest('.trail-live-status').hidden,false);
trailStatus('');
assert.strictEqual($('status').closest('.trail-live-status').hidden,true);
"""
        proc = subprocess.run(["node", "-"], input=harness, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
