"""Controlled service boundaries for the production assisted graph and composer."""
from copy import deepcopy
from collections import Counter
import json
import re

import pytest

import domain_investigation as domains
import langgraph_multi_model_soc as graph
from request_time_contract import request_time_bounds
from scripts.investigation_checkpoint import graph_run, pin_rolling_time
from scripts import mcp_dispatch_ledger as ledger
from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle

OBJECTIVE = "Show me the highest-risk accounts in the last hour."
MEASURE = "Risk means at least three failed logins."
QUAY_REPLY = "Use the badge readers at the North quay."
MARKER = "\n\nAnalyst clarification: "


def installation(index="k_u31", st="s:17", alias="North quay turnstiles", account="object_19"):
    return {
        "index": index, "sourcetype": st, "enabled": True, "capability": "authentication",
        "source_aliases": [alias],
        "bindings": {"account": account, "destination": "surface_28", "outcome": "verdict_13", "realm": "space_9"},
        "outcomes": {"failure": "R7", "success": "A2"}, "context": [{"field": "kind_35", "value": "gate"}],
        "field_notes": {account: {"description": "The person trying to enter", "aliases": ["badge holder"]}},
    }


class CustomerInstallation(AbsoluteOracle):
    compiled_source_plan = True

    def __init__(self, rows):
        super().__init__("supported_zero", hours=1)
        self.settings = rows
        profile = self.inputs.profile
        profile.update(indexes=[], sourcetype_to_indexes={}, sourcetype_semantics={},
                       sourcetype_field_inventory={}, index_sourcetype_field_inventory={})
        for row in rows:
            index, st = row["index"], row["sourcetype"]
            profile["indexes"].append({"index": index, "sourcetypes": [st]})
            profile["sourcetype_to_indexes"][st] = [index]
            profile["sourcetype_semantics"][st] = {
                "description": row["source_aliases"][0],
                "use_cases": [row["capability"]], "sources": ["customer installation"],
            }
            fields = {"indexes": [index], "fields": [{"field": f} for f in row["bindings"].values()]}
            profile["sourcetype_field_inventory"][st] = fields
            profile["index_sourcetype_field_inventory"][index] = {st: fields}
        self.proposals = []
        self.packets = []
        self.probes = []
        self.records = []
        self.withheld = set()
        for row in rows:
            physical = row["bindings"]
            # Identical handles in different realms must not merge. Other
            # context, successful decisions, and two denials are near misses.
            for acct, realm, outcome, kind, n in [
                ("sam", "west", "R7", "gate", 3), ("sam", "east", "R7", "gate", 1),
                ("jo", "west", "R7", "gate", 2), ("jo", "west", "A2", "gate", 7),
                ("jo", "west", "R7", "other", 4), ("nin", "east", "R7", "gate", 5),
            ]:
                for _ in range(n):
                    self.records.append({"index": row["index"], "sourcetype": row["sourcetype"],
                        physical["account"]: acct, physical.get("realm", "unused_realm"): realm, physical["destination"]: "pier-A",
                        physical["outcome"]: outcome, "kind_35": kind})

    @staticmethod
    def response(rows):
        return {"structured": {"results": rows, "truncated": False, "total_rows": len(rows)}}

    def dispatch(self, args, **kwargs):
        pinned = pin_rolling_time(args)
        handle = ledger.begin_dispatch("splunk_run_query", pinned, kwargs["intent"])
        result = self.evaluate_query(pinned)
        ledger.received_dispatch(handle, 200)
        ledger.finish_dispatch(handle, "completed")
        return result

    def evaluate_query(self, args):
        query = args["query"]
        if "inventory_cards" in query:
            cards = [json.dumps({"index": r["index"], "sourcetype": r["sourcetype"], "sources": ["quay"]})
                     for r in self.settings]
            return self.response([{"inventory_cards": cards, "source_pair_count": len(cards)}])
        assert {k: args[k] for k in self.bounds} == self.bounds
        selection = [r for r in self.settings if f'index="{r["index"]}"' in query
                     and f'sourcetype="{r["sourcetype"]}"' in query]
        assert selection, "Fixture cannot evaluate an unknown population"
        grouped = Counter()
        evidence = []
        for setting in selection:
            roles = setting["bindings"]
            pair = (setting["index"], setting["sourcetype"])
            full = [r for r in self.records if (r["index"], r["sourcetype"]) == pair]
            scoped = [r for r in full if r["kind_35"] == "gate"]
            ok = scoped and pair not in self.withheld
            sample = scoped[0] if ok else {}
            outcomes = Counter(r[roles["outcome"]] for r in scoped)
            witness = ({k: sample[f] for k, f in roles.items()}
                       | {"host": "pier-A", "raw": json.dumps(sample)}) if ok else None
            evidence.append({"index": pair[0], "sourcetype": pair[1], "records": len(full),
                 "failure_count": outcomes["R7"], "success_count": outcomes["A2"],
                 "bound_count": len(scoped) if ok else 0, "witness": json.dumps(witness)})
            for r in scoped:
                if r[roles["outcome"]] == "R7":
                    grouped[pair + (r[roles.get("realm", roles["destination"])], r[roles["account"]])] += 1
        if " AS witness " in query or " as witness " in query:
            self.probes.append(deepcopy(args))
            return self.response(evidence)
        self.searches.append(deepcopy(args))
        # Our transport only evaluates this measured pipeline. Unknown
        # source fields, grouping, threshold, or sort cannot get a canned pass.
        for setting in selection:
            for required in (setting["bindings"]["account"], setting["bindings"].get("realm", setting["bindings"]["destination"]),
                             setting["bindings"]["outcome"], "kind_35", "gate", "R7"):
                assert required in query
        shape = re.search(r"stats count AS event_count BY ([\w ]+) \|", query)
        assert shape and shape[1] in {"index sourcetype realm account", "population realm account", "realm account"}
        keys = shape[1].split()
        lower = re.search(r"where event_count\s*>=\s*(\d+)", query, re.I)
        assert lower and re.search(r"sort 0 -\s*event_count", query, re.I)
        from environment_rank_sources import _population_key
        counts = Counter()
        for (index, st, realm, name), n in grouped.items():
            setting = next(s for s in selection if (s["index"], s["sourcetype"]) == (index, st))
            population = _population_key(setting) + ("/realm" if "realm" in setting["bindings"] else "/host")
            fields = {"index": index, "sourcetype": st, "realm": realm, "account": name, "population": population}
            counts[tuple(fields[k] for k in keys)] += n
        rows = [dict(zip(keys, identity), event_count=count) for identity, count in counts.items() if count >= int(lower[1])]
        return self.response(sorted(rows, key=lambda r: (-r["event_count"], r["account"])))

    discovery = dispatch
    answer_transport = dispatch

    def model(self, **kwargs):
        packet = kwargs["user_payload"]
        if "candidates" in packet and "original_objective" in packet:
            self.packets.append(deepcopy(packet))
            return self.proposals.pop(0)(packet)
        return super().model(**kwargs)

    def invoke(self, question, context=None):
        rolling = {"earliest_time": "-1h", "latest_time": "now"}
        clock = {"mode": "request_start", "request_anchor_epoch": int(self.bounds["latest_time"])}
        with self.patched_services(), request_time_bounds(rolling), graph_run(execution_time=clock), ledger.tracked_mcp_dispatches():
            state = {"question": question, "request_time_bounds": rolling, "source_inventory_required": True,
                     "clarification_context": {"environment_aware": True, **(context or {})}}
            state = graph.build_graph().invoke(state, {"recursion_limit": 75})
            state["output"]["actual_mcp_dispatches"] = ledger.dispatch_snapshot()
            state["output"]["graph_checkpoint"] = {"persistent": True, "version": "1.0", **clock}
            return state


def proposal(action, prompt="", phrase="", selected=None):
    def fixture(packet):
        options = packet["candidates"]
        ids = [c["id"] for c in options if selected is None or c["id"] in selected]
        return {"action": action, "source_ids": ids, "source_phrase": phrase,
                "group_role": "account", "outcome": "failure", "question": prompt, "reason": "Analyst needs a measure" if prompt else "Scope and measure supplied"}
    return fixture


@pytest.fixture
def configured(tmp_path, monkeypatch):
    monkeypatch.setattr(domains, "SETTINGS_PATH", tmp_path / "domains.json")
    monkeypatch.setenv("AGTSMITH_GRAPH_CHECKPOINT_ROOT", str(tmp_path / "checkpoints"))
    monkeypatch.setenv("AGTSMITH_SOURCE_INVENTORY_CACHE_DIR", str(tmp_path / "inventory"))
    def configure(*rows):
        env = CustomerInstallation(list(rows))
        for row in rows:
            domains.save_domain_setting(row, env.inputs.profile)
        return env
    return configure


def test_ordinary_ambiguous_objective_reaches_the_local_planner_before_asking(configured):
    env = configured(installation())
    env.proposals.append(proposal("ask_measure", "What should count as risk for an account?"))
    pending = env.invoke(OBJECTIVE)
    assert len(env.packets) == 1, pending.get("semantic_clarification")
    packet, = env.packets
    assert packet["original_objective"] == OBJECTIVE and packet["replies"] == []
    assert "North quay turnstiles" in str(packet["candidates"])
    assert pending["semantic_clarification"]["required"]
    assert pending["semantic_clarification"]["prompt"].count("?") == 1
    assert not env.searches


@pytest.mark.parametrize("idx,st,alias,field", [
    ("q_432", "x:77", "North quay turnstiles", "object_19"),
    ("z_83", "se:6", "Mobile gangway readers", "holder_x70"),
])
def test_complete_question_uses_installed_source_and_its_fields(configured, idx, st, alias, field):
    env = configured(installation(idx, st, alias, field))
    question = f"Using the {alias}, show the highest-risk accounts in the last hour. {MEASURE}"
    env.proposals.append(proposal("verify", phrase=alias))
    state = env.invoke(question)
    assert env.packets and len(env.probes) == len(env.searches) == 1, state.get("output")
    assert field in env.searches[0]["query"] and state["output"]["execution_status"] == "complete"
    rows = state["output"]["spl_results_preview"]
    assert [(row["realm"], row["account"], int(row["event_count"])) for row in rows] == [
        ("east", "nin", 5), ("west", "sam", 3)]
    assert all(row["index"] == idx and row["sourcetype"] == st for row in rows)


@pytest.mark.parametrize("no_records", [True, False])
def test_unverified_source_and_supported_zero_have_different_receipts(configured, no_records):
    setting = installation()
    env = configured(setting)
    if no_records:
        env.records.clear()
    else:
        # Keep valid, observed source bindings, with one failure below three.
        env.records = [env.records[0]]
    family = setting["source_aliases"][0]
    question = f"Using {family}, show the highest-risk accounts in the last hour. {MEASURE}"
    env.proposals.append(proposal("verify", phrase=family))
    state = env.invoke(question)
    assert len(env.probes) == 1
    assert len(env.searches) == int(not no_records)
    assert (state["output"]["execution_status"] == "complete") is not no_records
    assert not state["output"].get("spl_results_preview")
    from web_ui_server import _build_mcp_chat_response
    card = _build_mcp_chat_response(question, {"result": state["output"]})
    assert family in card["summary"]
    if no_records:
        assert not card["outcome"]["success"] and not card["result"].get("executed_query_args")
        assert card["result"]["environment_verification"]["coverage"]["unverified_sources"]
    else:
        assert card["outcome"]["code"] == "complete"
        assert card["result"]["execution_reproduction"]["status"] == "available"
        assert not card["result_rows"] and "at least 3" in card["summary"]
        assert all(v in card["summary"] for v in env.bounds.values())
        receipt = card["result"]["environment_verification"]["answer_receipt"]
        assert receipt["operation_id"] and all(receipt[k] == v for k, v in env.bounds.items())


def test_compatible_populations_preserve_separate_identity_namespaces(configured):
    first = installation()
    second = installation("g_65", "g:32", "Canal lock badge readers", "badge_21")
    env = configured(first, second)
    env.proposals.append(proposal("verify"))
    state = env.invoke(f"{OBJECTIVE} {MEASURE}")
    assert len(env.searches) == 1
    rows = state["output"]["spl_results_preview"]
    identities = {(row["population"], row["realm"], row["account"], int(row["event_count"])) for row in rows}
    populations = {row["population"] for row in rows}
    assert len(populations) == 2
    assert identities == {(scope, realm, name, count) for scope in populations
                          for realm, name, count in (("east", "nin", 5), ("west", "sam", 3))}


def test_split_failures_pool_before_threshold_without_combining_realms(configured):
    first = installation()
    second = installation("g_65", "g:32", first["source_aliases"][0], "badge_21")
    env = configured(first, second)
    env.records = []
    for setting, failures in [(first, 2), (second, 1)]:
        fields = setting["bindings"]
        for realm, n in [("east", failures), ("west", 1)]:
            env.records.extend([{"index": setting["index"], "sourcetype": setting["sourcetype"],
                                 fields["account"]: "shared", fields["realm"]: realm, fields["destination"]: "quay",
                                 fields["outcome"]: "R7", "kind_35": "gate"}] * n)
    env.proposals.append(proposal("verify"))
    state = env.invoke(f"{OBJECTIVE} {MEASURE}")
    assert state["output"]["spl_results_preview"] == [{"realm": "east", "account": "shared", "event_count": 3}]
    assert state["environment_verification"]["coverage"]["overlap_note"]


def test_answer_query_limit_lists_each_unsearched_mapping(configured, monkeypatch):
    import environment_rank_sources as ranks
    first = installation()
    second = installation("g_65", "g:32", first["source_aliases"][0], "badge_21")
    env = configured(first, second)
    # Both binding probes succeed. Exercise the independent limit on the
    # final query with a semantically equivalent oversized two-partition SPL.
    compile_search = ranks._compile
    def verbose_multi_source(sources, *args):
        query = compile_search(sources, *args)
        return query + " " * 5000 if len(sources) > 1 else query
    monkeypatch.setattr(ranks, "_compile", verbose_multi_source)
    env.proposals.append(proposal("verify"))
    state = env.invoke(f"{OBJECTIVE} {MEASURE}")
    proof = state["environment_verification"]
    assert proof["status"] == "verified"
    included, = proof["verified_sources"]
    excluded, = proof["coverage"]["unverified_sources"]
    assert "could not fit" in excluded["reason"]
    assert included["dataset"]["index"] in proof["query_args"]["query"]
    assert excluded["dataset"]["index"] not in proof["query_args"]["query"]
    assert state["output"]["requested_answer_complete"] is False


@pytest.mark.parametrize("blank_roles", [False, True])
def test_ambiguous_source_choice_accepts_a_typed_description_and_keeps_the_measure(configured, blank_roles):
    from clarification_composer import clarification_spec, resume_clarification
    from public_result_projection import project_public_result

    first = installation()
    second = installation("g_65", "g:32", "Canal lock gatehouse", "badge_21")
    del second["bindings"]["realm"]
    env = configured(first, second)
    question = MARKER.join([OBJECTIVE, MEASURE])
    env.proposals.append(proposal("choose_sources", "Should I use the quay badges or the gatehouse?"))
    state = env.invoke(question)
    public = project_public_result(state["output"])
    spec = clarification_spec(public)
    assert len(spec["choices"]) == 2 and not env.searches
    assert spec["prompt"] == "Which records should I use to count failed logins?"
    assert {option["label"] for option in spec["choices"]} == {"North quay turnstiles", "Canal lock gatehouse"}
    reply = resume_clarification(spec, question, QUAY_REPLY)
    assert QUAY_REPLY in reply["effective_question"]
    def resolve(packet):
        choice = next(c for c in packet["candidates"] if c["index"] == first["index"])
        result = proposal("verify", phrase="North quay", selected=[choice["id"]])(packet)
        if blank_roles:
            result.update(source_ids=[], group_role="", outcome="")
        return result
    env.proposals.append(resolve)
    state = env.invoke(reply["effective_question"], reply["clarification_context"])
    assert env.packets[-1]["replies"] == [MEASURE, QUAY_REPLY]
    assert len(env.searches) == 1 and "g_65" not in env.searches[0]["query"]
    assert {r["index"] for r in state["output"]["spl_results_preview"]} == {first["index"]}


@pytest.mark.parametrize("failure", ["unknown_id", "outside_source_phrase", "offline"])
def test_unusable_planner_never_dispatches_a_candidate_with_an_unconfirmed_scope(configured, failure):
    env = configured(installation())
    def unusable(packet):
        if failure == "offline":
            raise TimeoutError("controlled offline planner")
        result = proposal("verify")(packet)
        if failure == "unknown_id":
            result["source_ids"] = ["outside_catalog"]
        else:
            result["source_phrase"] = "outside the analyst's text"
        return result
    env.proposals.extend([unusable, unusable])
    state = env.invoke(f"{OBJECTIVE} {MEASURE}")
    assert env.packets and not env.searches
    assert state["output"]["execution_status"] != "complete"
    assert state["output"]["environment_interpretation"]["fallback_reason"]


def test_operator_remap_changes_planner_choices_and_native_binding(configured):
    env = configured(installation())
    # Follow the same ordinary source description before and after the admin
    # changes its nickname and account column using the real settings store.
    original = env.settings[0]
    changed = installation(alias="Floating bridge badges", account="badge_col_91")
    for r in env.records:
        r["badge_col_91"] = "mapped-" + r["object_19"]
    for setting in (original, changed):
        env.settings = [setting]
        domains.save_domain_setting(setting, env.inputs.profile)
        alias = setting["source_aliases"][0]
        env.proposals.append(proposal("verify", phrase=alias))
        state = env.invoke(f"Using {alias}, show highest-risk accounts in the last hour. {MEASURE}")
        actual = [r["account"] for r in state["output"]["spl_results_preview"]]
        if setting is original:
            assert actual == ["nin", "sam"]
        else:
            assert actual == ["mapped-nin", "mapped-sam"]
            assert "badge_col_91" in env.searches[-1]["query"]
            assert "object_19" not in env.searches[-1]["query"]
        assert alias in str(env.packets[-1]["candidates"])


def test_unrelated_application_domain_uses_its_own_event_class_and_source(configured):
    setting = installation("qv775", "d:handshake", "Pier transfer scanner", "carrier_7")
    setting["capability"] = "application"
    setting["field_notes"] = {"carrier_7": {"description": "Courier handling the transfer", "aliases": ["operator"]}}
    env = configured(setting)
    question = "Using the pier transfer scanner, which accounts had at least three failed parcel handovers in the last hour?"
    env.proposals.append(proposal("verify", phrase="pier transfer scanner"))
    state = env.invoke(question)
    assert state["output"]["execution_status"] == "complete", state.get("environment_verification")
    assert env.packets[0]["candidates"][0]["capability"] == "application"
    assert [(r["account"], int(r["event_count"])) for r in state["output"]["spl_results_preview"]] == [
        ("nin", 5), ("sam", 3)]
    assert "carrier_7" in env.searches[0]["query"]


def test_an_unrelated_outcome_domain_cannot_enter_a_failed_login_count(configured):
    badge = installation()
    billing = installation("g_65", "g:32", "Accounts payable charge attempts", "payer_21")
    billing["capability"] = "application"
    billing["field_notes"] = {"payer_21": {"description": "Account charged for a purchase", "aliases": ["payer"]}}
    env = configured(badge, billing)

    def select(packet):
        candidate = next(c for c in packet["candidates"] if c["capability"] == "authentication")
        return proposal("verify", selected=[candidate["id"]])(packet)

    env.proposals.append(select)
    state = env.invoke(f"{OBJECTIVE} {MEASURE}")
    assert len(env.searches) == 1, state.get("environment_interpretation")
    assert billing["index"] not in env.searches[0]["query"]
    assert {r["index"] for r in state["output"]["spl_results_preview"]} == {badge["index"]}


def test_valid_source_does_not_authorize_the_opposite_event_class(configured):
    env = configured(installation())

    def reversed_event(packet):
        result = proposal("verify")(packet)
        result["outcome"] = "success"
        return result

    env.proposals.append(reversed_event)
    state = env.invoke(f"{OBJECTIVE} {MEASURE}")
    assert env.packets and not env.searches
    assert state["output"]["execution_status"] != "complete"


def test_partial_native_results_keep_their_rows_and_name_the_unverified_source(configured):
    from web_ui_server import _build_mcp_chat_response

    good = installation()
    missing = installation("g_65", "g:32", "Canal lock badge readers", "badge_21")
    env = configured(good, missing)
    env.withheld.add((missing["index"], missing["sourcetype"]))
    question = f"{OBJECTIVE} {MEASURE}"
    env.proposals.append(proposal("verify"))
    state = env.invoke(question)
    card = _build_mcp_chat_response(question, {"result": state["output"]})
    assert len(env.searches) == 1 and missing["index"] not in env.searches[0]["query"]
    assert card["outcome"]["code"] == "incomplete" and not card["results_complete"]
    assert card["result"]["execution_reproduction"]["status"] == "available"
    assert [(r["account"], int(r["event_count"])) for r in card["result_rows"]] == [("nin", 5), ("sam", 3)]
    assert all(r["index"] == good["index"] for r in card["result_rows"])
    assert all(r["source_aliases"][0] in card["summary"] for r in (missing, good))
    gap, = card["result"]["environment_verification"]["coverage"]["unverified_sources"]
    assert gap["dataset"] == {"index": missing["index"], "sourcetype": missing["sourcetype"]}


def test_source_only_reply_keeps_the_known_population_and_asks_only_for_the_missing_rule(configured):
    from clarification_composer import clarification_spec, resume_clarification
    from public_result_projection import project_public_result

    quay = installation()
    gate = installation('g_65', 'g:32', 'Canal lock gatehouse', 'badge_21')
    env = configured(quay, gate)
    env.proposals.append(proposal('ask_measure', 'How should I define risk?'))
    first = env.invoke(OBJECTIVE)
    source = resume_clarification(clarification_spec(project_public_result(first['output'])), OBJECTIVE,
                                  'Use the North quay turnstiles.')
    env.proposals.append(proposal('choose_sources', 'Which population should I use?'))
    second = env.invoke(source['effective_question'], source['clarification_context'])
    pending = clarification_spec(project_public_result(second['output']))
    assert pending and 'North quay turnstiles' in pending['prompt'] and 'risk' in pending['prompt']
    assert not pending['choices'] and not env.searches
    rule = resume_clarification(pending, source['effective_question'], MEASURE)
    env.proposals.append(proposal('verify'))  # Proposal included both sources; only the named one is in scope.
    final = env.invoke(rule['effective_question'], rule['clarification_context'])
    assert final['output']['requested_answer_complete']
    assert [entry['dataset']['index'] for entry in final['environment_verification']['verified_sources']] == [quay['index']]
    assert final['environment_interpretation']['time_bounds'] == second['environment_interpretation']['time_bounds']
