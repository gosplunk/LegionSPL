import unittest

from observation_planning import pick_source, checked_plan, needs_evidence


class ContinuationTests(unittest.TestCase):
    def setUp(self):
        self.env = {"inventory_receipt": {"status": "observed", "authorization_refreshed": True, "identity": "test", "complete": True},
                    "indexes": [{"index": "aa17", "sourcetypes": ["x"]}, {"index": "aa91", "sourcetypes": ["x"]}]}
        self.settings = [{"index": "aa17", "sourcetype": "x", "enabled": True, "source_aliases": ["kiln samplers"]},
                         {"index": "aa91", "sourcetype": "x", "enabled": True, "source_aliases": ["dryer timers"]}]
        self.question = "For our kiln samplers, show the highest average dwell by furnace."
        self.state = {"question": self.question, "source_environment": self.env, "clarification_context": {"model_first_spl": True},
                      "analyst_requirement_contract": {"time": {"supported": True}},
                      "raw_planner_proposal": {"selected_tool": "splunk_get_metadata"}}

    def test_metadata_request_continues_in_verified_source(self):
        self.assertTrue(needs_evidence(self.state))
        self.assertEqual(pick_source(self.state, self.settings), {"index":"aa17","sourcetype":"x"})
        self.assertIsNone(pick_source({**self.state,"question": "Compare kiln samplers and dryer timers"}, self.settings))
        self.env['inventory_receipt']['authorization_refreshed'] = False
        self.assertIsNone(pick_source(self.state, self.settings))

    def test_catalog_and_existing_route(self):
        self.assertFalse(needs_evidence({**self.state, "question": "What indexes are available?",
                                         "raw_planner_proposal": {"selected_tool":"splunk_get_indexes"}}))
        self.assertFalse(needs_evidence({**self.state, "sequence_planner": {}}))

    def test_unoffered_field_and_unrequested_restriction(self):
        profile = {"label":"Kiln sampler", "filters":[], "fields": {f:{"meaning":m,"examples":["one"]} for f,m in
                   [('k91','furnace'),('d12','dwell time')]}}
        p = {"status":"ready","profile":"p1", "group_by":["k91"],"aggregates":[{"function":"avg","field":"d12","alias":"mean_dwell"}],
             "order":[{"field":"mean_dwell","direction":"desc"}],"limit":1,"filters":[],"calculations":[],
             "unresolved":[]}
        c = self.state['analyst_requirement_contract']
        self.assertEqual(checked_plan(p,profile,c,self.question)['group_by'],['k91'])
        for override in ({"group_by":["not_present"]},{"filters":[{"field":"k91","value":"one"}]},{"unresolved":["missing comparison"]}):
            with self.assertRaises(ValueError):
                checked_plan({**p,**override},profile,c,self.question)

    def test_strict_role_evidence_rejects_plausible_reverse_binding_and_wrong_rank(self):
        from observation_planning import _check_logical_operands
        fields = {"X": {"role_name": "sending station identifier"},
                  "Y": {"role_name": "receiving station identifier"}}
        logical = {"analysis": {"dimensions": [{"name":"receiver","role":"receiving_station_identifier"}],
                          "measures": [{"name":"variety", "function":"dc", "field":"receiver"}],
                          "ranking":[{"field":"variety"}]}}
        good = {"aggregates":[{"function":"dc","field":"Y","alias":"distinct_receivers"},
                              {"function":"count","field":"","alias":"messages"}],
                "order":[{"field":"distinct_receivers","direction":"desc"}]}
        _check_logical_operands(good,fields,logical)
        with self.assertRaisesRegex(ValueError, "logical role"):
            _check_logical_operands({**good,"aggregates":[{**good["aggregates"][0],"field":"X"}]},fields,logical)
        with self.assertRaisesRegex(ValueError, "different measure"):
            _check_logical_operands({**good,"order":[{"field":"messages","direction":"desc"}]},fields,logical)

    def test_generic_business_reply_retains_the_actual_question_and_pinned_window(self):
        from clarification_composer import clarification_spec, resume_clarification
        from observation_planning import _clarification
        q = "What happened at our kiln samplers last hour?"
        proposal = {"clarification":"Is temperature per chamber or per specimen?",
                    "choices":["Per chamber","Per specimen"]}
        first = _clarification(proposal,{})
        view = {"question":q,"execution_status":"not_executed","results_complete":False,
                "semantic_clarification":first,"graph_checkpoint":{"version":"1.0","persistent":True,
                "request_anchor_epoch":1796140647}}
        spec = clarification_spec(view)
        second = resume_clarification(spec,q,"use an individual piece")
        context = second["clarification_context"]
        self.assertEqual(context["observation_decision"]["question"],proposal["clarification"])
        self.assertEqual(context["response"],"use an individual piece")
        self.assertEqual(context["execution_time"]["request_anchor_epoch"],1796140647)
        self.assertIsNone(_clarification(proposal,{"clarification_context":context}))
        different = {"clarification": "Which unit should I use?", "choices": ["Per hour", "Per day"]}
        self.assertIsNotNone(_clarification(different, {"clarification_context": context}))
        later = {**context, "observation_decision": {**context["observation_decision"], "answered_turns": 2}}
        self.assertIsNone(_clarification(different, {"clarification_context": later}))

    def test_unrelated_source_name_fragment_does_not_claim_source_scope(self):
        other = {**self.env, "indexes":[{"index":"qa_press_fixture","sourcetypes":["opaque01"]}]}
        self.assertIsNone(pick_source({**self.state,"question":"What happened on my diamond press?","source_environment":other},[]))
        truncated = {**self.env, "inventory_receipt":{**self.env["inventory_receipt"],"truncated":True}}
        self.assertIsNone(pick_source({**self.state,"source_environment":truncated},self.settings))

    def test_percentage_cannot_reverse_the_event_denominator(self):
        p = {"status":"ready","group_by":[],"aggregates":[{"function":"count_if","field":"v","value":"0","alias":"n"},
            {"function":"count","field":"v","alias":"d"}],"filters":[],"order":[],"limit":0}
        profile = {"fields":{"v":{"meaning":"volts"}},"filters":[]}
        calc = {"function":"percent","alias":"rate","numerator":"n","denominator":"d"}
        for result, numerator, denominator in [(True,"n","d"),(False,"d","n")]:
            spec = {**p,"calculations":[{**calc,"numerator":numerator,"denominator":denominator}]}
            if result:
                checked_plan(spec, profile, {}, "What percent of voltage readings were zero?")
            else:
                with self.assertRaisesRegex(ValueError, "qualifying subset"):
                    checked_plan(spec,profile,{},"What percent of voltage readings were zero?")

    def test_valid_advisory_plan_cannot_satisfy_an_uncaptured_denominator(self):
        s = {**self.state, "question":"What percentage of kiln samples were zero?",
             "raw_planner_proposal":{"selected_tool":"splunk_run_query"},
             "model_first_intent":{"proposal":{"operation":"other","deliverables":[
                    {"kind":"percent","quote":"What percentage of kiln samples were zero"}]}},
             "planner_output":{"analytical_plan_status":{"valid":True}}}
        self.assertTrue(needs_evidence(s))

    def test_retry_explains_which_requested_aggregate_is_missing(self):
        p = {"status":"insufficient","unresolved":["too few sample rows"],"group_by":["rack"],
             "aggregates":[{"function":"dc","field":"device","alias":"types"}],"filters":[],
             "order":[{"field":"types","direction":"desc"}],"limit":1}
        fields = {k:{} for k in ("rack","device")}
        with self.assertRaisesRegex(ValueError, "does not express values"):
            checked_plan(p,{"filters":[],"fields":fields},{},self.question,[{"kind":"values","quote":"which devices"}])

    def test_source_check_cannot_substitute_for_final_receipt(self):
        from public_result_projection import _public_observations
        result = {"observation_investigation":{"source":{"index":"a","sourcetype":"b"},"status":"verified",
                  "verification":{"probes":[]}}}
        view = {"execution_status":"complete","requested_answer_complete":True,"spl_results_preview":[{"number":4}],
                "evidence":{"top_entities":[{"number":4}]},"execution_reproduction":{"status":"unavailable"}}
        _public_observations(result,view)
        self.assertFalse(view["requested_answer_complete"])
        self.assertEqual(view["spl_results_preview"],[])
        self.assertEqual(view["evidence"]["top_entities"],[])


def test_source_check_resumes_without_repeating_probes_or_restoring_spent_budget(monkeypatch):
    import json
    import observation_planning as planning

    dataset = {"index":"opaque_7", "sourcetype":"stream_4"}
    question = "For our kiln samplers, which rack saw the widest variety of coatings? List the coatings."
    state = {"question":question, "field_bind_output":{"dataset":dataset},
             "analyst_requirement_contract":{"time":{"earliest":"1700000000","latest":"1700003600"}},
             "model_first_intent":{"proposal":{"deliverables":[{"kind":"values","quote":"List the coatings"}]}}}
    setting = {**dataset,"enabled":True,"field_notes":{"r3":{"description":"The sampling rack."},
                                                       "x7":{"description":"The coating placed on the sample."}}}
    sample = {**dataset,"_raw":json.dumps({"r3":"west","x7":"matte"}),"r3":"west","x7":"matte"}
    census = dict.fromkeys(("before_extract","scanned","native_population","physical_population"), "12")
    census.update(dict.fromkeys(("invalid_roles","disagreements","copies_r3","copies_x7"),"0"))
    calls = []

    class Ledger:
        stored = None

        def operation(self, _, key, build):
            if self.stored is None:
                self.stored = build()
            return self.stored

    def native(args, *, intent, max_attempts):
        calls.append(intent)
        assert max_attempts == 1 and args["earliest_time"] == "1700000000"
        row = census if intent == "observation_binding_census" else sample
        return {"structured":{"results":[row],"total_rows":1,"truncated":False}}

    def planner(**request):
        calls.append(request["call_role"])
        packet = request["user_payload"]
        if "answer_forms" in packet:
            return {key: "s2" if key == "member_names" else "absent" for key in packet["answer_forms"]}
        assert packet["source_evidence"]["sampled_events"] == 1
        assert "2023-" in packet["source_evidence"]["earliest_inclusive"]
        assert "matte" not in json.dumps(packet)
        return {"status":"ready","profile":"p1","group_by":["r3"],"filters":[],"unresolved":[],
                "aggregates":{"dc":[{"field":"x7","alias":"variety"}],
                              "values":[{"field":"x7","alias":"coatings"}]},
                "calculations":{},"order":[{"field":"variety","direction":"desc"}],"limit":1}

    ledger = Ledger()
    monkeypatch.setattr(planning,"current_run",lambda:ledger)
    proof, budget = planning.verify(state,native,planner,[("test-local","planner")],[setting])
    assert proof["status"] == "verified", proof.get("reason")
    assert proof["bindings"]["x7"] == setting["field_notes"]["x7"]["description"]
    # Simulate an interruption after committing the proof but before checkpointing the updated budget.
    resumed, resumed_budget = planning.verify(state,native,planner,[("test-local","planner")],[setting])
    assert resumed == proof and resumed_budget == budget
    assert budget["remaining"] >= 1 and budget["used"] == 2
    assert calls == ["observation_schema_sample","planner","planner","observation_binding_census"]


def test_comparison_literal_excludes_dates_operators_and_negation():
    from observation_planning import _literal
    assert _literal("0","how many were zero?")
    assert _literal("32","how many showed thirty-two defects?")
    assert not _literal("1","between 2026-11-1 and 2026-12-2")
    assert not _literal("=0","how many were zero?")
    assert not _literal("0","how many were not zero?")


def test_logical_objective_is_request_local_and_separate_from_physical_evidence(monkeypatch):
    from types import SimpleNamespace
    import observation_planning as planning

    recorded = {}
    question = "For the ceramic line, which kiln processed the widest variety of colors?"
    base = {"question": question,
            "analyst_requirement_contract": {"time": {"earliest": "1796176800", "latest": "1796180400"}},
            "clarification_context": {"original_question": question, "response": "By kiln."},
            "raw_planner_proposal": {"selected_tool": "splunk_get_metadata", "tool_args": {"query": "irrelevant"}},
            "expected_answer": "EVALUATOR_ONLY"}
    def operation(kind, key, read):
        recorded.update(kind=kind, key=key)
        return read()

    def respond(**arguments):
        recorded.update(arguments)
        return {"producer": "ceramic line", "deliverables": [
            {"kind": "number of different members", "quote": question}]}

    monkeypatch.setattr(planning, "current_run", lambda: SimpleNamespace(operation=operation))
    result = planning.capture_objective(base, [("local-tag", "planner")], respond)
    assert result["bounds"] == recorded["key"]["bounds"] == ["1796176800", "1796180400"]
    assert recorded["kind"] == "observation_objective"
    packet = recorded["user_payload"]
    assert packet["original_objective"] == question and packet["reply"] == "By kiln."
    assert "irrelevant" not in repr(packet) and "EVALUATOR_ONLY" not in repr(packet)
    assert planning._deliverables({**base, "observation_objective": result}) == result["proposal"]["deliverables"]


def test_drop_no_requirement_when_planner_supplies_an_unattributable_quote(monkeypatch):
    from types import SimpleNamespace
    import observation_planning as planning

    question = "Which kiln processed the most colors, and what were those colors?"
    state = {"question": question,
             "analyst_requirement_contract": {"time": {"earliest": "1796176800", "latest": "1796180400"}}}
    monkeypatch.setattr(planning, "current_run", lambda: SimpleNamespace(operation=lambda kind, key, read: read()))
    reading = planning.capture_objective(state, [("local-tag", "planner")], lambda **args: {
        "producer": "kiln",
        "deliverables": [{"kind": "number of different members", "quote": question},
                         {"kind": "list of member identities", "quote": "invented wording"}]})
    assert "reason" in reading
    assert not planning._deliverables({**state, "observation_objective": reading})

def test_rank_by_spread_cannot_become_group_name_total_or_reversed_order():
    from observation_planning import _check_logical_operands
    import pytest
    fields={"origin":{"role_name":"origin station identifier"},"arrival":{"role_name":"arrival port identifier"},
            "class_id":{"role_name":"arrival cargo category"}}
    logical={"analysis":{"dimensions":["origin_station","arrival_port"],
             "measures":[{"name":"span","alias":"spread","function":"dc","field":"arrival_port"},
                         {"name":"visits","function":"count","field":""}],
             "ranking":[{"field":"spread","direction":"desc","limit":10}]}}
    aggs=[{"function":"dc","field":"arrival","alias":"different_ports"},{"function":"count","field":"","alias":"n"}]
    wanted={"group_by":["origin"],"aggregates":aggs,"order":[{"field":"different_ports","direction":"desc"}],"limit":1}
    _check_logical_operands(wanted,fields,logical)
    for alters in [{"order":[]},{"order":[{"field":"origin","direction":"desc"}]},
                   {"order":[{"field":"n","direction":"desc"}]},{"order":[{"field":"different_ports","direction":"asc"}]},
                   {"group_by":["class_id"]},
                   {"aggregates":aggs+[{"function":"dc","field":"class_id","alias":"classes"}],
                    "order":[{"field":"classes","direction":"desc"}]}]:
        with pytest.raises(ValueError):
            _check_logical_operands({**wanted,**alters},fields,logical)
    # Identical function plus identical alias still cannot select another physical entity.
    with pytest.raises(ValueError):
        _check_logical_operands({**wanted,"aggregates":[{**aggs[0],"field":"class_id"},aggs[1]]},fields,logical)
    tied={**logical,"analysis":{**logical["analysis"],"ranking":[*logical["analysis"]["ranking"],{"field":"n","direction":"asc"}],
        "measures":[logical["analysis"]["measures"][0],{"name":"n","function":"count","field":""}]}}
    with pytest.raises(ValueError):
        _check_logical_operands({**wanted,"order":[*wanted["order"],{"field":"n","direction":"desc"}]},fields,tied)


def test_binding_schema_offers_only_authorized_extra_population_restrictions():
    from observation_planning import _schema
    offered = {"p1": {"label": "meter", "filters": [], "fields": {"g9": {"examples": ["blue", "red"]}}}}
    question = "Give the count of blue beads."
    empty = _schema(offered, [], question, {})
    assert empty["properties"]["filters"]["maxItems"] == 0
    authority = {"population_authority": {"predicates": [{"field": "g9", "operator": "eq", "value": "blue"},
                                                         {"field": "g9", "operator": "eq", "value": "red"}]}}
    field = _schema(offered, [], question, authority)["properties"]["filters"]
    assert field["items"]["properties"]["value"]["enum"] == ["blue"]


def test_numerical_cardinal_does_not_replace_an_explicit_text_label():
    from observation_planning import _literal
    assert _literal("0","How many were zero?")
    for textual in ('"zero"', "'zero'", "“zero”", "‘zero’"):
        assert not _literal("0","How many were labeled "+textual+"?")
        assert _literal("zero","How many were labeled "+textual+"?")
