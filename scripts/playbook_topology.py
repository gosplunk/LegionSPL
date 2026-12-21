"""Read-only, import-light description of the real investigation topology.

No engine, model, configuration or MCP module is imported. Registrations and
router predicates are read from Python ASTs; presentation metadata must cover
every registered node. Decisions are projections of router functions, not
extra LangGraph nodes. Profiles and feature flags never rewrite this graph.
"""
from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
from functools import cached_property, lru_cache
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GRAPH_PATH = "scripts/langgraph_multi_model_soc.py"
PROGRESS_PATH = "scripts/investigation_progress.py"

STAGES = (
    ("intake", "Intake", "Accept the question and check supported scope.", "#9BAAC5"),
    ("grounding", "Grounding", "Plan and bind the request to environment and field evidence.", "#8FA7FF"),
    ("review", "Review", "Produce a candidate and apply only the requested reviews.", "#B59AFF"),
    ("validation_execution", "Validation & execution", "Enforce contracts and validate evidence before approved execution.", "#49D9F9"),
    ("evidence", "Evidence", "Check returned evidence and choose deterministic or model interpretation.", "#78CAB3"),
    ("finish", "Finish", "Build the answer and close the graph; delivery follows separately.", "#A7B6CF"),
)

# id: stage, label, execution type, purpose, optional profile-associated branch.
# A conditional-inference label does not assert that a model was called.
NODE_DETAILS = {
    "investigation_evidence": ("evidence", "Bind evidence references", "controller", "Create request-owned facts and record lineage from actual execution; missing metrics remain unknown.", "core"),
    "attack_context": ("evidence", "ATT&CK evidence context", "controller", "Resolve local dataset references and distinguish observed behavior from candidate hypotheses; no model endorsement is proof.", "core"),
    "pivot_plan": ("evidence", "Propose linked pivots", "controller", "Prepare bounded evidence-linked next actions for analyst selection; this node never executes a pivot.", "core"),
    "ingest_question": ("intake", "Question intake", "controller", "Create the ingest-owned requirement, time and collection contracts.", "core"),
    "guardrail": ("intake", "Scope guardrail", "controller", "Check whether the request is supported and read-only.", "core"),
    "planner": ("grounding", "Plan", "conditional_inference", "Build a bounded plan; saved, deterministic and fallback paths can avoid or replace a model proposal.", "core"),
    "environment_grouped_count": ("validation_execution", "Verify and count events", "conditional_data", "Verify configured source mappings in the investigation window and execute the approved grouped count.", "core"),
    "field_bind": ("grounding", "Bind environment", "conditional_data", "Bind environment hints; MCP fallback is optional and unresolved scope can defer binding.", "core"),
    "field_discovery": ("grounding", "Discover fields", "conditional_data", "Perform bounded discovery when needed; scalar or unresolved-scope cases can skip the operation.", "core"),
    "field_strategy": ("grounding", "Verify field strategy", "conditional_data", "Resolve trusted native/extraction capabilities from scoped field evidence.", "core"),
    "discovery_step": ("grounding", "Test source evidence", "conditional_data", "Execute one bounded discovery action for an unresolved source question, retain its evidence, and conditionally choose another useful action. A node visit does not itself prove a search dispatch.", "core"),
    "domain_knowledge": ("grounding", "Resolve domain", "controller", "Bind a known read-only domain query shape to the grounded request.", "core"),
    "writer": ("review", "Build SPL", "conditional_inference", "Select compiled/template/non-query candidates or draft SPL with the writer; record runtime routing decisions.", "core"),
    "detect_regex_slots": ("review", "Check regex slots", "conditional_inference", "Validate extraction slots. A malformed candidate may use the request’s bounded query repair.", "core"),
    "resolve_regex_sme": ("review", "Resolve Regex SME", "conditional_data", "Resolve inherited SPL Writer or explicit specialist configuration and health; never fall back from an explicit assignment.", "core"),
    "generate_regex": ("review", "Regex SME", "conditional_inference", "Generate regex payloads through a separate typed specialist call, including when the physical model is shared with the writer.", "core"),
    "validate_regex": ("review", "Validate regex", "conditional_data", "Check capture contracts and qualify patterns against bounded representative evidence using native Splunk rex.", "core"),
    "assemble_regex_slots": ("review", "Assemble regex slots", "controller", "Insert validated payloads into exact typed slots; unresolved slots block execution and no model rewrites the assembled SPL.", "core"),
    "spl_validate": ("review", "Analyst SPL review", "conditional_inference", "Review requested operational SPL; non-query and canonical inventory cases can pass through without inference.", "operational"),
    "security_review": ("review", "Security review", "conditional_inference", "Review security candidates and prepare peer routing; non-security state passes through.", "security"),
    "peer_review": ("review", "Peer adjudication", "conditional_inference", "Choose between writer and reviewer candidates when runtime routing requests adjudication.", "security"),
    "peer_review_2": ("review", "Second peer", "conditional_inference", "Perform the separately routed second peer pass, normally the legacy observe-mode path.", "security"),
    "validate_final_plan": ("validation_execution", "Validate plan", "conditional_data_and_inference", "Run conditional bounded proof probes and enforce policy, environment and intent; internal repair is not a graph self-loop.", "core"),
    "field_policy": ("validation_execution", "Fields-first policy", "controller", "Rewrite from trusted field evidence and validate the resulting plan again.", "core"),
    "semantic_gate": ("validation_execution", "Semantic coverage", "controller", "Compare the requirement contract, typed plan, SPL and declared output schema.", "core"),
    "semantic_candidate_select": ("validation_execution", "Validate candidate evidence", "conditional_data_and_inference", "Select a grounded candidate using parser/live-evidence gates and shared budgets; optional repair stays inside this node.", "core"),
    "run_tool": ("validation_execution", "Execute approved tool", "conditional_data", "Dispatch the approved read-only tool or return blocked without dispatch. Node completion alone is not an MCP execution receipt; earlier metadata/proof/parser probes can also use Splunk.", "core"),
    "post_execution": ("evidence", "Validate returned evidence", "controller", "Normalize and score results, then decide evidence/summary routing; this node disables diagnostic retries.", "core"),
    "deterministic_evidence_pack": ("evidence", "Factual evidence pack", "controller", "Package validated factual evidence without model critique; eligible facts can come from any review profile.", "metadata"),
    "analyst_evidence_review": ("evidence", "Analyst evidence review", "conditional_inference", "Review executed evidence when runtime routing requests analyst interpretation.", "operational"),
    "security_evidence_review": ("evidence", "Security evidence review", "conditional_inference", "Review executed evidence when runtime routing requests security interpretation.", "security"),
    "summarize": ("finish", "Build answer", "conditional_inference", "Build the terminal answer using validated facts or an optional summary model; blocked and incomplete outcomes also pass here.", "core"),
    "finalize": ("finish", "Close graph", "controller", "Return the terminal graph state; reaching END does not certify search execution or answer success.", "core"),
}

ROUTE_LABELS = {
    "route_after_guardrail": "Supported scope?",
    "route_environment_interpretation": "How should the investigation continue?",
    "route_after_field_strategy": "Source discovery needed?",
    "route_after_discovery_step": "Another useful discovery action?",
    "route_after_regex_detection": "Which review is required?",
    "route_after_regex_resolution": "Regex specialist available?",
    "route_after_regex_generation": "Regex contract accepted?",
    "route_after_regex_validation": "Native regex validated?",
    "route_after_regex_assembly": "Regex slots assembled?",
    "route_after_security_review": "Peer adjudication requested?",
    "route_after_peer_review": "Second peer requested?",
    "route_after_validation": "Plan valid?",
    "route_after_field_policy": "Fields policy valid?",
    "route_after_semantic_gate": "Semantic coverage valid?",
    "route_after_semantic_candidate": "Candidate approved?",
    "route_after_run_tool": "Evidence interpretation route",
}

BRANCH_LABELS = {
    "route_environment_interpretation": {"field_bind": "Continue with normal field discovery", "environment_grouped_count": "Verify the selected population", "summarize": "Return the planner decision"},
    "route_after_guardrail": ("If scope is supported", "If scope is blocked"),
    "route_after_field_strategy": {"discovery_step": "If source evidence is unresolved",
                                   "domain_knowledge": "When the source is grounded",
                                   "summarize": "When the analyst must select a log family"},
    "route_after_discovery_step": ("If another bounded discovery action is useful", "When discovery can stop"),
    "route_after_regex_detection": {
        "validate_regex": "If the analyst supplied the exact pattern",
        "resolve_regex_sme": "If a regex payload needs generation",
        "summarize": "If regex slots cannot be resolved",
        "spl_validate": "If analyst SPL review is required",
        "security_review": "If security review is required and enabled",
        "validate_final_plan": "If review is unnecessary or a typed plan already determines the outcome",
    },
    "route_after_regex_resolution": ("If the specialist is available", "If the specialist is unavailable"),
    "route_after_regex_generation": ("If the regex payload passes its contract", "If the specialist fails or abstains"),
    "route_after_regex_validation": ("If native validation passes", "If native validation fails"),
    "route_after_regex_assembly": ("If all slots are assembled", "If assembly fails"),
    "route_after_security_review": {"peer_review": "If peer adjudication is required and enabled",
                                    "validate_final_plan": "If peer adjudication is unnecessary or disabled"},
    "route_after_peer_review": ("If a second peer is required", "If one peer is sufficient"),
    "route_after_validation": ("If plan validation passes", "If plan validation fails"),
    "route_after_field_policy": ("If fields policy passes", "If fields policy fails"),
    "route_after_semantic_gate": ("If semantic coverage passes", "If semantic coverage fails"),
    "route_after_semantic_candidate": ("If a candidate is approved", "If no candidate is approved"),
    "route_after_run_tool": {
        "deterministic_evidence_pack": "If factual delivery is sufficient or review is separate",
        "analyst_evidence_review": "If analyst interpretation is required",
        "security_evidence_review": "If security interpretation is required",
    },
}


class TopologyCoverageError(ValueError):
    """Source topology changed without matching presentation/route coverage."""


@dataclass(frozen=True)
class Source:
    path: str
    text: str
    tree: ast.Module

    @cached_property
    def functions(self) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
        return {n.name: n for n in self.tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    def ref(self, symbol: str) -> dict[str, Any]:
        node = self.functions[symbol]
        return {"path": self.path, "symbol": symbol, "line": node.lineno, "end_line": node.end_lineno}

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode()).hexdigest()


@lru_cache(maxsize=24)
def _read_cached(path: str, modified: int, size: int, relative: str) -> Source:
    text = Path(path).read_text(encoding="utf-8")
    return Source(relative, text, ast.parse(text, filename=relative))


def read_source(relative: str, root: Path = ROOT) -> Source:
    path = root / relative
    stat = path.stat()
    return _read_cached(str(path), stat.st_mtime_ns, stat.st_size, relative)


def _literal_assignment(source: Source, name: str) -> Any:
    for node in source.tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else node.targets[0] if isinstance(node, ast.Assign) else None
        if isinstance(target, ast.Name) and target.id == name:
            return ast.literal_eval(node.value)
    raise TopologyCoverageError(f"Missing source assignment: {source.path}:{name}")


def _endpoint(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in {"START", "END"}:
        return node.id
    raise TopologyCoverageError(f"Nonliteral graph endpoint: {ast.unparse(node)}")


def route_branches(function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[dict[str, Any]]:
    """Read all return paths, retaining precedence and exact local predicates."""
    branches: list[dict[str, Any]] = []

    def returned(value: ast.AST, conditions: list[str], line: int) -> None:
        if isinstance(value, ast.IfExp):
            predicate = ast.unparse(value.test)
            returned(value.body, [*conditions, predicate], line)
            returned(value.orelse, [*conditions, f"not ({predicate})"], line)
        else:
            branches.append({"target": _endpoint(value), "conditions": conditions,
                             "predicate": " and ".join(f"({item})" for item in conditions) or "True", "line": line})

    def walk(statements: list[ast.stmt], paths: list[list[str]]) -> list[list[str]]:
        for statement in statements:
            if not paths:
                break
            if isinstance(statement, ast.Return):
                if statement.value is None:
                    raise TopologyCoverageError(f"Empty route return: {function.name}")
                for path in paths:
                    returned(statement.value, path, statement.lineno)
                paths = []
            elif isinstance(statement, ast.If):
                test = ast.unparse(statement.test)
                paths = walk(statement.body, [[*p, test] for p in paths]) + walk(statement.orelse, [[*p, f"not ({test})"] for p in paths])
            elif not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Pass)):
                raise TopologyCoverageError(f"Unsupported route control flow: {function.name}:{statement.lineno}")
        return paths

    if walk(function.body, [[]]):
        raise TopologyCoverageError(f"Route can fall through: {function.name}")
    for priority, branch in enumerate(branches):
        branch.update(id=f"{function.name}:{priority}", priority=priority)
    return branches


def route_bindings(function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[dict[str, Any]]:
    """Retain local definitions and the conditions under which they exist."""
    bindings: list[dict[str, Any]] = []

    def walk(statements: list[ast.stmt], conditions: list[str]) -> None:
        for statement in statements:
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                target = statement.targets[0] if isinstance(statement, ast.Assign) else statement.target
                if statement.value is None:
                    continue
                binding = {"target": ast.unparse(target), "expression": ast.unparse(statement.value), "line": statement.lineno}
                if conditions:
                    binding["predicate"] = " and ".join(f"({condition})" for condition in conditions)
                bindings.append(binding)
            elif isinstance(statement, ast.If):
                predicate = ast.unparse(statement.test)
                walk(statement.body, [*conditions, predicate])
                walk(statement.orelse, [*conditions, f"not ({predicate})"])

    walk(function.body, [])
    return bindings


def extract_graph(source: Source) -> dict[str, Any]:
    """Read build_graph registrations, then expand only its registered routers."""
    function = source.functions.get("build_graph")
    if function is None:
        raise TopologyCoverageError(f"No build_graph: {source.path}")
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    registered_lines = set()
    # Only top-level registration statements. Do not mistake tracing wrappers
    # or internal operation loops for StateGraph registration/edges.
    for statement in function.body:
        call = statement.value if isinstance(statement, ast.Expr) else None
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Name) or call.func.value.id != "graph":
            continue
        method = call.func.attr
        if method in {"add_node", "add_edge", "add_conditional_edges"}:
            registered_lines.add(call.lineno)
        if method == "add_node":
            if len(call.args) != 2 or not isinstance(call.args[1], ast.Name):
                raise TopologyCoverageError("Node registration is no longer a plain callable; inspect subgraph semantics")
            if call.args[1].id not in source.functions:
                raise TopologyCoverageError("Imported callable/subgraph registration needs explicit source coverage")
            nodes.append({"id": _endpoint(call.args[0]), "function": call.args[1].id, "source": source.ref(call.args[1].id)})
        elif method == "add_edge":
            edges.append({"source": _endpoint(call.args[0]), "target": _endpoint(call.args[1]), "kind": "direct", "line": call.lineno})
        elif method == "add_conditional_edges":
            if len(call.args) != 2 or not isinstance(call.args[1], ast.Name):
                raise TopologyCoverageError("Conditional registration changed; route map must be inspected")
            router = call.args[1].id
            route_function = source.functions[router]
            branches = route_branches(route_function)
            bindings = route_bindings(route_function)
            route = {"id": router, "source_node": _endpoint(call.args[0]), "branches": branches,
                     "bindings": bindings, "source": source.ref(router)}
            routes.append(route)
            for target in dict.fromkeys(b["target"] for b in branches):
                edges.append({"source": route["source_node"], "target": target, "kind": "conditional",
                              "route_id": router, "cases": [b for b in branches if b["target"] == target], "line": call.lineno})
    for call in ast.walk(function):
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id == "graph" and call.func.attr in {"add_node", "add_edge", "add_conditional_edges"} and call.lineno not in registered_lines:
            raise TopologyCoverageError("Conditional/dynamic graph registrations need explicit variant coverage")
    ids = {n["id"] for n in nodes}
    if len(ids) != len(nodes):
        raise TopologyCoverageError("Duplicate graph node registration")
    for edge in edges:
        if edge["source"] not in ids | {"START"} or edge["target"] not in ids | {"END"}:
            raise TopologyCoverageError(f"Unknown route/edge target: {edge['source']} -> {edge['target']}")
        edge["id"] = f"graph:{edge['source']}->{edge['target']}"
        edge["graph_edge"] = True
    return {"nodes": nodes, "edges": edges, "routes": routes, "source": source.ref("build_graph")}


def _settings(source: Source) -> dict[str, dict[str, Any]]:
    returned = next(n for n in source.functions["_topology_settings"].body if isinstance(n, ast.Return))
    if not isinstance(returned.value, ast.Dict):
        raise TopologyCoverageError("Topology settings are no longer a literal flag map")
    result = {}
    uses: dict[str, list[dict[str, Any]]] = {}
    for function in source.functions.values():
        for node in ast.walk(function):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr != "get":
                continue
            receiver = node.func.value
            if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name) and receiver.func.id == "_topology_settings" and node.args and isinstance(node.args[0], ast.Constant):
                uses.setdefault(node.args[0].value, []).append({"symbol": function.name, "line": node.lineno})
    for key, value in zip(returned.value.keys, returned.value.values):
        if not isinstance(value, ast.Call) or ast.unparse(value.func) != "_env_flag":
            raise TopologyCoverageError("Unknown topology flag implementation")
        identity = ast.literal_eval(key)
        result[identity] = {"environment": ast.literal_eval(value.args[0]), "default": ast.literal_eval(value.args[1]), "applies_at": uses.get(identity, [])}
    return result


def _event_contract(progress: Source) -> dict[str, Any]:
    steps = _literal_assignment(progress, "JOURNEY_UI_STEPS")
    journey_ids = {row["node"] for row in steps}
    aliases = _literal_assignment(progress, "WORKFLOW_STAGE_TO_JOURNEY_NODE")
    mapping = {node: None if node == "ingest_question" else node if node in journey_ids else aliases.get(node) for node in NODE_DETAILS}
    return {
        "node_to_reported_stage": mapping,
        "stage_aliases": aliases,
        "duration_fields": _literal_assignment(progress, "GRAPH_NODE_DURATION_FIELDS"),
        "observed_identity": "Use a concrete observed graph_node and explicit event source when supplied; a router observation proves only the returned target, not which same-target predicate fired.",
        "observer_receipt": {"opt_in": "progress_cb.playbook_observer=True", "identity": ["id", "run_id", "sequence"],
                             "node_fields": ["kind=node", "node", "phase", "attempt_id", "duration_ms"],
                             "route_fields": ["kind=route", "node=router_function", "phase=selected", "target"],
                             "source": "scripts/playbook_observation.py", "note": "Only confirmed observer receipts prove starts, finishes or selected targets; receipt attempt_id identifies visits."},
        "legacy_enter": "Initial guardrail and linear-order next-node enters are reported hints, not proof of execution or actual routing.",
        "legacy_complete": "Stage-log completions are reported stage records; evidence aliases and skipped logs cannot establish a unique executed graph node.",
        "legacy_coalescing": "Legacy streaming de-duplicates node ids and stage keys; no visit_id is supplied by that source.",
        "trace": "intent_fidelity_trace records concrete successfully completed node boundaries, bounded to 32; it has no node-start or measured duration guarantee.",
        "missing": "Missing, aliased or out-of-order telemetry means unknown; it does not mean queued, executed, bypassed or failed.",
        "lifecycle": ["package_response"],
    }


def _groups(source: Source) -> list[dict[str, Any]]:
    specifications = [
        ("planner_fallback", "Planner fallback", ["planner"], "Configured planner candidates are attempted inside the planner; no graph return edge.", ["planner_node", "_planner_model_candidates"]),
        ("typed_plan_repair", "Structured plan repair", ["planner", "writer"], "Conditional bounded structured-plan repair and compilation happen inside these operations, not as a separate model node.", ["_process_planner_analytical_plan", "_preferred_analytical_candidate"]),
        ("validation_repair", "Validation and repair", ["validate_final_plan"], "Conditional proof probes precede up to 3 validation attempts. The first can perform 2 validation passes, later attempts 1; repair limits and re-validation remain internal, with no graph self-loop.", ["validate_final_plan_node", "_validate_final_plan_with_numeric_evidence"]),
        ("candidate_repair", "Candidate validation and repair", ["semantic_candidate_select"], "Parser/live-evidence selection and optional budgeted repair are internal; a second validation is not a second graph visit.", ["semantic_candidate_select_node"]),
        ("post_execution_checks", "Post-execution checks", ["post_execution"], "Result scoring is internal. Diagnostics are called with allow_retry=False; retained retry-result fields do not establish an enabled retry route.", ["post_execution_node"]),
    ]
    rows = []
    for identity, label, members, purpose, symbols in specifications:
        refs = [source.ref(symbol) for symbol in symbols]
        loops = [{"symbol": symbol, "line": n.lineno, "expression": ast.unparse(n.iter) if isinstance(n, ast.For) else ast.unparse(n.test)}
                 for symbol in symbols for n in ast.walk(source.functions[symbol]) if isinstance(n, (ast.For, ast.While))]
        rows.append({"id": identity, "label": label, "purpose": purpose, "member_ids": members,
                     "graph_node": False, "graph_edge": False, "kind": "internal_operation", "sources": refs, "source_loops": loops})
    return rows


def _legacy_fidelity(source: Source, graph: dict[str, Any]) -> dict[str, Any]:
    function = source.functions["describe_multi_model_graph"]
    literals = {n.targets[0].id: ast.literal_eval(n.value) for n in function.body
                if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and n.targets[0].id in {"canonical_nodes", "canonical_edges"}}
    old_nodes = {n["id"] for n in literals["canonical_nodes"]}
    old_edges = {(e["from"], e["to"]) for e in literals["canonical_edges"]}
    actual_nodes = {n["id"] for n in graph["nodes"]} | {"START", "END"}
    actual_edges = {(e["source"], e["target"]) for e in graph["edges"]}
    return {"source": source.ref("describe_multi_model_graph"), "missing_nodes": sorted(actual_nodes - old_nodes),
            "extra_nodes": sorted(old_nodes - actual_nodes), "missing_edges": [list(e) for e in sorted(actual_edges - old_edges)],
            "extra_edges": [list(e) for e in sorted(old_edges - actual_edges)],
            "active_projection_is_compiled_graph": True,
            "notes": ["Canonical and active describe the same registered graph; feature flags affect runtime routing.",
                      "Descriptor labels describe broad intent; actual router predicates and their priority are authoritative."]}


def describe_playbook_topology(topology_settings: dict[str, bool] | None = None, *, profile: str | None = None) -> dict[str, Any]:
    """Return a JSON-safe descriptor, without running/importing any pipeline."""
    if profile not in {None, "metadata", "operational", "security"}:
        raise ValueError("Unknown review profile")
    source = read_source(GRAPH_PATH)
    progress = read_source(PROGRESS_PATH)
    graph = extract_graph(source)
    validate_graph_metadata(graph)
    settings = _settings(source)
    provided = topology_settings or {}
    if set(provided) - set(settings):
        raise ValueError("Unknown topology setting")
    if any(type(value) is not bool for value in provided.values()):
        raise ValueError("Topology settings must be booleans")
    effective_settings = {key: bool(provided.get(key, value["default"])) for key, value in settings.items()}
    nodes = []
    for registered_node in graph["nodes"]:
        identity = registered_node["id"]
        stage, label, execution, purpose, branch = NODE_DETAILS[identity]
        nodes.append({"id": identity, "label": label, "kind": "node", "stage_id": stage,
                      "purpose": purpose, "backend_identity": identity, "implementation": registered_node["function"],
                      "execution_type": execution, "branch": branch, "graph_node": True, "source": registered_node["source"]})
    for identity, stage in [("START", "intake"), ("END", "finish")]:
        boundary = {"id": identity, "label": identity, "kind": "node", "subtype": "boundary", "stage_id": stage,
                      "purpose": "Compiled graph boundary; not a timed process or success assertion.", "backend_identity": identity,
                      "execution_type": "boundary", "branch": "core", "graph_node": False}
        if identity == "START":
            nodes.insert(0, boundary)
        else:
            nodes.append(boundary)
    node_lookup = {n["id"]: n for n in nodes}
    edges = []
    for route in graph["routes"]:
        source_node = route["source_node"]
        router = route["id"]
        decision = "route:" + router
        route["decision_id"] = decision
        nodes.append({"id": decision, "kind": "decision", "label": ROUTE_LABELS.get(router, router),
                      "stage_id": node_lookup[source_node]["stage_id"], "source_node": source_node, "parent_node": source_node,
                      "backend_identity": router, "source": route["source"], "execution_type": "routing",
                      "branch": "core", "graph_node": False, "purpose": "Projection of the registered router, not an extra LangGraph step.",
                      "route_id": router, "branches": route["branches"], "bindings": route["bindings"]})
        edges.append({"id": f"binding:{source_node}->{decision}", "source": source_node, "target": decision,
                      "kind": "router_binding", "graph_edge": False, "route_id": router, "label": "", "branch": "core"})
    for edge in graph["edges"]:
        projected = dict(edge)
        if edge["kind"] == "conditional":
            projected["source"] = "route:" + edge["route_id"]
            projected["id"] = "view:" + edge["id"]
            projected["canonical_edge_id"] = edge["id"]
            projected["graph_edge"] = False
            labels = BRANCH_LABELS[edge["route_id"]]
            targets = list(dict.fromkeys(branch["target"] for route in graph["routes"]
                                        if route["id"] == edge["route_id"] for branch in route["branches"]))
            projected["condition_label"] = (labels[edge["target"]] if isinstance(labels, dict)
                                            else labels[targets.index(edge["target"])])
        projected["label"] = node_lookup[edge["target"]]["label"] if edge["kind"] == "conditional" else ""
        projected["branch"] = node_lookup[edge["target"]].get("branch", "core")
        edges.append(projected)
    stages = [{"id": identity, "label": label, "description": description, "accent": accent,
               "node_ids": [node["id"] for node in nodes if node["stage_id"] == identity]} for identity, label, description, accent in STAGES]
    variants = []
    variant_sources = []
    for identity, label, relative, note in [
        ("agentic", "Legacy agentic CLI", "scripts/langgraph_agentic_soc.py", "Retained legacy CLI graph; evaluate_step can return to execute_step within max_steps. Investigation API modes use the main graph and do not invoke this automatic continuation path."),
        ("minimal", "Minimal tool chain", "scripts/langgraph_minimal_flow.py", "Separate graph with its own policy/tool-chain routes, not a subset of the multi-model reviewer graph."),
    ]:
        other = read_source(relative)
        variant_sources.append(other)
        variants.append({"id": identity, "label": label, "kind": "separate_graph", "same_compiled_graph": False,
                         "purpose": note, "topology": extract_graph(other)})
    variants.append({"id": "deterministic_mcp", "label": "Deterministic MCP", "kind": "graph_bypass", "same_compiled_graph": False,
                     "purpose": "MCP pipeline routing can call _run_mcp_chat_query_deterministic directly; no multi-model graph nodes are implied.",
                     "source": {"path": "scripts/web_ui_server.py", "symbol": "_run_mcp_chat_query"},
                     "routing_source": {"path": "scripts/mcp_deterministic_routing.py", "symbol": "resolve_mcp_chat_pipeline"}})
    variants.append({"id": "pipeline_router", "label": "Pre-graph pipeline routing", "kind": "pre_graph", "same_compiled_graph": False,
                     "execution_type": "conditional_inference", "purpose": "An optional edge model proposes assisted versus deterministic MCP routing, with deterministic vetoes/fallback; this is outside build_graph.",
                     "source": {"path": "scripts/mcp_pipeline_router.py", "symbol": "resolve_pipeline_route"}})
    variants.append({"id": "structured_pivot", "label": "Selected linked pivot", "kind": "request_entry", "same_compiled_graph": True,
                     "purpose": "The server resolves the analyst-selected pivot from its saved parent and submits the linked question through this same graph. The suggestion itself performs no search.",
                     "source": {"path": "scripts/web_ui_server.py", "symbol": "_run_structured_pivot_investigation"}})
    related = [read_source(relative) for relative in ["scripts/spl_runtime_routing.py", "scripts/spl_query_repair.py", "scripts/inference_tasks.py", "scripts/intent_fidelity_trace.py", "scripts/mcp_pipeline_router.py"]]
    if (ROOT / "scripts/playbook_observation.py").exists():
        related.append(read_source("scripts/playbook_observation.py"))
    return {"schema_version": 1, "id": "multi_model", "label": "Multi-model investigation",
            "stages": stages, "nodes": nodes, "edges": edges, "graph_edges": graph["edges"], "routes": graph["routes"],
            "groups": _groups(source), "subgraphs": [], "variants": variants,
            "unregistered_helpers": [{"id": name, "source": source.ref(name), "graph_node": False,
                                       "purpose": "Legacy helper is not registered in build_graph."}
                                      for name in ["route_after_spl_validate", "evidence_review_node"] if name in source.functions],
            "execution_type_semantics": "Potential work within a node, not a model-call or search-execution receipt. Earlier grounding/proof/parser probes can also use the data plane.",
            "repair_policy": {"setting": "AGTSMITH_QUERY_REPAIR_LIMIT", "zero": "Retains stage-local limits; does not establish a fixed global retry count.",
                              "positive": "Optional shared per-investigation repair-call cap; source accepts values 1 through 10.",
                              "source": {"path": "scripts/inference_tasks.py", "symbol": "claim_query_repair"}},
            "routing_paths": {"source": {"path": "scripts/spl_runtime_routing.py", "symbol": "_primary_path"},
                              "primary": ["FAST_PATH", "DISCOVERY_PATH", "WRITER_PATH"], "overlays": ["REPAIR_PATH", "ESCALATED_REVIEW_PATH"],
                              "same_compiled_graph": True, "purpose": "Runtime diagnostic annotations; they do not create separate graph variants or establish executed nodes."},
            "profile": profile, "profile_semantics": "Classification hints only; runtime_routing_output decisions, typed-plan authority and settings determine the actual route.",
            "profile_source": progress.ref("classify_review_profile"), "profile_skip_hints_source": progress.ref("skipped_nodes_for_profile"),
            "topology_settings": effective_settings, "settings_definitions": settings,
            "settings_origin": "provided" if topology_settings is not None else "declared_source_defaults",
            "compiled_graph_settings_dependent": False,
            "routing_modes": {"observe": "Controller uses legacy review recommendations.", "prefer": "Controller uses conditional runtime recommendations.", "enforce": "Controller uses conditional runtime recommendations with required escalation failures blocked."},
            "lifecycle": [{"id": "package_response", "label": "Package response", "graph_node": False, "stage_id": "finish", "kind": "post_graph", "purpose": "HTTP response assembly; can be reported skipped or lightweight."},
                          {"id": "delivery", "label": "Deliver response", "graph_node": False, "stage_id": "finish", "kind": "transport", "purpose": "Terminal HTTP/SSE delivery, not a LangGraph node."}],
            "terminal_outcomes": {"graph_end_is_success": False,
                                  "result_fields": ["supported", "validation_ok", "execution_status", "results_complete", "answer_complete", "rows_returned", "validation_reason"],
                                  "notes": ["Blocked and unsupported paths still summarize and finalize.", "A complete zero-row answer differs from unexecuted or incomplete evidence.", "Cancellation, timeout, transport/model failure can terminate outside the compiled END edge; no invented exception edges are drawn."]},
            "event_contract": _event_contract(progress), "fidelity": _legacy_fidelity(source, graph),
            "provenance": {"method": "static_python_ast", "source": graph["source"], "executes_pipeline": False,
                           "source_sha256": {s.path: s.sha256 for s in [source, progress, *variant_sources, *related]}}}


def validate_graph_metadata(graph: dict[str, Any]) -> None:
    registered = {n["id"] for n in graph["nodes"]}
    if registered != set(NODE_DETAILS):
        raise TopologyCoverageError(f"Node metadata mismatch: missing={sorted(registered-set(NODE_DETAILS))}; obsolete={sorted(set(NODE_DETAILS)-registered)}")
    routers = {route["id"] for route in graph["routes"]}
    if routers != set(ROUTE_LABELS):
        raise TopologyCoverageError(f"Router metadata mismatch: missing={sorted(routers-set(ROUTE_LABELS))}; obsolete={sorted(set(ROUTE_LABELS)-routers)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["metadata", "operational", "security"])
    parser.add_argument("--settings-json", default="{}")
    args = parser.parse_args()
    print(json.dumps(describe_playbook_topology(json.loads(args.settings_json) or None, profile=args.profile), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
