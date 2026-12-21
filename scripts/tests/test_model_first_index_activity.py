"""Bounded index enumeration through the normal planner, writer and dispatch gates."""
import json
import re
import sqlite3
from types import SimpleNamespace

import pytest

from active_index_inventory import operation, validate
from scripts.investigation_context import SOURCE_ENVIRONMENT
from spl_candidate_validation import result_evidence_completeness
import langgraph_multi_model_soc as graph


@pytest.mark.parametrize("question,empty", [
    ("Which indexes have data in the last hour?", False),
    ("Which Splunk indexes had events over the past hour?", False),
    ("Which indexes were active in the past 15 minutes?", True),
    ("Show the three busiest indexes by event count over the past two hours.", False),
])
def test_index_inventory_executes_beyond_field_samples(question, empty, monkeypatch, tmp_path):
    state = graph.ingest_question({"question": question})
    contract = state["analyst_requirement_contract"]
    clock = contract["time"]
    window = {"earliest_time": "1700000000", "latest_time": "1700003600"}
    monkeypatch.setattr("investigation_checkpoint.pin_rolling_time", lambda args: window)
    receipt = {"status": "observed", "interface": "search_visible_tstats_metadata",
               "identity": "analyst", "authorization_refreshed": True, "truncated": False, "window": clock}
    env = {"indexes": [{"index": f"visible{i}", "sourcetypes": ["meter"]} for i in range(24)],
           "inventory_receipt": receipt, "interpretation_sample_receipt": {
               "samples": [{"index": f"visible{i}", "sourcetype": "meter"} for i in range(3)]}}
    # One index has more members than the generic 16-value Boolean proof.
    env["indexes"][0]["sourcetypes"].extend(f"type-{i}" for i in range(20))
    if empty:
        env.update(indexes=[], interpretation_sample_receipt={"samples": []})
    state.update(source_environment=env, interpretation_pending=True, supported=True,
                 clarification_context={"model_first_spl": True},
                 query_budget_output={"limit": 5, "used": 2, "remaining": 3, "events": []})
    monkeypatch.setattr("model_first_intent.plan", lambda *args: {"model": "fixture-planner", "proposal": {"operation": "other"}})
    monkeypatch.setattr("model_first_intent.rederive", lambda *args: None)
    for node in [graph.planner_node, graph.field_bind_node, graph.field_discovery_node, graph.field_strategy_node]:
        state.update(node(state))
    assert state["field_strategy_output"] == {"index_activity": True}
    dbpath = tmp_path / "checkpoint.sqlite3"
    db = sqlite3.connect(dbpath)
    db.execute("create table legion_operations (kind, status, result_json)")
    db.execute("create table events (idx, sourcetype)")
    db.executemany("insert into events values (?, ?)", [
        ("visible0", "meter"), ("visible23", "meter"), ("visible23", "meter"),
        ("unauthorized", "meter"), ("visible7", "denied_sourcetype"), ("_internal", "meter")])
    if contract.get("ranking"):
        db.executemany("insert into events values (?, ?)", [("visible2", "meter"), ("visible3", "meter")])
    monkeypatch.setattr("investigation_checkpoint.current_run", lambda: SimpleNamespace(path=dbpath))
    calls = []

    def writer(**kwargs):
        calls.append(kwargs["call_role"])
        payload = kwargs["user_payload"]
        scope = payload["grounded_operation"]["scope"]
        query = scope + " | stats count by index"
        if contract.get("ranking"):
            query += " | sort 0 -count +index | head 3"
        reply = {"selected_tool": "splunk_run_query", "tool_args": {"query": query, **payload["transport"]}}
        record = {"value": reply, "receipts": [{"success": True, "role": "writer", "model": kwargs["model"]}]}
        db.execute("insert into legion_operations values ('model', 'completed', ?)", (json.dumps(record),))
        db.commit()
        return reply

    def run_native(args, **kwargs):
        assert {k: args[k] for k in window} == window
        stages = args["query"].split(" | ")
        match = re.fullmatch(r"search (.+)", stages[0])
        assert stages[1] == "stats count by index"
        where = match[1].replace("index=", "idx=").replace(" sourcetype", " AND sourcetype")
        if empty:
            assert where == "(idx=* NOT idx=_* NOT idx=*)"
            where = "0"
        sql = "select idx,count(*) from events where " + where + " group by idx"
        if contract.get("ranking"):
            assert stages[2:] == ["sort 0 -count +index", "head 3"]
            sql += " order by count(*) desc, idx asc limit 3"
        counts = db.execute(sql).fetchall()
        return {"structured": {"results": [{"index": i, "count": n} for i, n in counts],
                               "total_rows": len(counts), "truncated": False}}

    monkeypatch.setattr(graph, "call_ollama_json", writer)
    monkeypatch.setattr(graph, "run_splunk_query_args", run_native)
    monkeypatch.setattr("spl_candidate_validation.validate_spl_with_parser", lambda _: {"passed": True})
    token = SOURCE_ENVIRONMENT.set(env)
    try:
        state.update(graph.writer_node(state))
        assert calls == ["writer"] and state["writer_inference_dispatched"]
        attempt, = state["field_strategy_output"]["model_first_writer"]["attempts"]
        assert attempt["controller_changes"] == ["explicit_search_command"]
        assert attempt["query"].startswith("(index=")
        state.update(graph.validate_final_plan_node(state))
        assert state["validation_ok"], state.get("validation_reason")
        state.update(graph.run_tool_node(state))
        answer = state["splunk_data"]
        assert result_evidence_completeness(answer) == "complete"
        expected = [{"index": "visible0", "count": 1}, {"index": "visible23", "count": 2}]
        if contract.get("ranking"):
            expected = [expected[1], expected[0], {"index": "visible2", "count": 1}]
        assert answer["structured"]["results"] == ([] if empty else expected)
        if empty:
            return
        spec = operation(contract, question, env)
        original = state["final_plan"]["tool_args"]["query"]
        validate(original.replace(spec["scope"], "(" + spec["scope"] + ")"), spec)
        for change in [spec["scope"].replace("visible23", "unauthorized"), spec["scope"] + " host=x"]:
            with pytest.raises(ValueError):
                validate(state["final_plan"]["tool_args"]["query"].replace(spec["scope"], change), spec)
        with pytest.raises(ValueError, match="metadata count"):
            validate("| tstats count where " + spec["scope"] + " by index", spec)
        for suffix in [")", " OR index=*", " | head 1"]:
            with pytest.raises(ValueError):
                validate(state["final_plan"]["tool_args"]["query"].replace(spec["scope"], spec["scope"] + suffix), spec)
        if spec.get("limit"):
            for rank in ["", " | head 3", " | sort 0 +count +index | head 3", " | sort 0 -count +index | head 4"]:
                with pytest.raises(ValueError):
                    validate("search " + spec["scope"] + " | stats count by index" + rank, spec)
        for truncated, interface in [(True, receipt["interface"]), (False, "bounded_authorized_event_inventory")]:
            bad_receipt = {**receipt, "truncated": truncated, "interface": interface}
            with pytest.raises(ValueError):
                operation(contract, question, {**env, "inventory_receipt": bad_receipt})
    finally:
        SOURCE_ENVIRONMENT.reset(token)
        db.close()


@pytest.mark.parametrize("status,rows,matched,expected,complete", [
    ("complete", [], True, "No authorized indexes had matching events", True),
    ("complete", [{"index": "site1", "count": "3"}], True, "1 authorized index had matching events", True),
    ("incomplete", [], True, "incomplete result", False),
    ("error", [], False, "search failed", False),
    ("complete", [], False, "could not be verified", False),
    ("complete", [{"index": "site1", "count": 0}], True, "incomplete index result table", False),
])
def test_public_index_activity_requires_complete_answer_receipt(status, rows, matched, expected, complete):
    import hashlib
    from public_result_projection import project_public_result

    query = '| tstats count where (index="site1" sourcetype="meter") by index'
    bounds = {"earliest_time": "1700000000", "latest_time": "1700003600"}
    digest = hashlib.sha256(query.encode()).hexdigest()
    data = {"question": "Which indexes have data in the last hour?", "selected_tool": "splunk_run_query",
            "intent": "index_activity", "result_columns": ["index", "count"],
            "supported": status == "complete", "execution_status": status, "results_complete": status == "complete",
            "requested_answer_complete": status == "complete", "rows_returned": len(rows), "total_rows": len(rows),
            "spl_results_preview": rows, "query_args": {"query": query, **bounds},
            "model_first_writer": {"status": "accepted", "final_query_sha256": digest},
            "actual_mcp_dispatches": {"calls": [{"tool": "splunk_run_query", "query_sha256": digest,
                "graph_node": "run_tool" if matched else "planner",
                "purpose": "index_activity" if matched else "source_inventory",
                "status": "completed", "response_received": True, **bounds}]}}
    view = project_public_result(data)
    assert expected in view["summary"]
    assert view["requested_answer_complete"] is complete
