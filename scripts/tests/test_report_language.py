"""Cross-domain controls for analytical intent capture and delivery."""
import unittest

from analyst_requirements import build_analyst_requirement_contract as capture
from report_language import membership, report_context
from spl_requirement_identifiers import requirement_identifier_guide as guide


class ReportLanguageTests(unittest.TestCase):
    def test_occurrences_are_independent(self):
        for question, expected in [
            ("Only events where Level is alert or info count toward the total. Show each event.", False),
            ("Only entries with Phase equal to Done count. How many are there per worker_id?", True),
            ("Show operations where op = \"count\". List each event separately.", False),
            ("We can count on accurate clocks. List each event.", False),
            ("Do not count the events. Return only host and _time.", False),
            ("What was the request count on Monday?", True),
            ("In the last hour, show the login count for each host.", True),
            ("Give me that count for the full day.", True),
            ("Show the count of logins and the sum of duration_ms by username.", True),
        ]:
            with self.subTest(question=question):
                self.assertEqual(expected, any(m.function == "count" for m in capture(question).measures))

    def test_field_occurrence(self):
        result = capture("How many non-null src_ip values per host?")
        self.assertEqual([("count", "src_ip")], [(m.function, m.field) for m in result.measures])

    def test_sort_is_not_grouping(self):
        for field in ("hop_no", "FlightID", "accountKey"):
            q = (f"List each event where site is north or south. Use {field} descending for sorting. "
                 f"The columns in order are {field}, timestamp, duration.")
            result = capture(q)
            self.assertFalse(result.dimensions)
            self.assertEqual((field, "timestamp", "duration"), result.output_projection)
            self.assertIn(field + ":desc", [x.value for x in result.required_literals])
            self.assertEqual({"north", "south"}, {p.value for p in result.population_authority.predicates if p.field == "site"})
            self.assertNotIn("display_after_calculation", guide(result.to_dict(), question=q)["report"])

    def test_detail_and_total_are_different_grains(self):
        q = ("Events tagged bronze or silver under tier are the ones that count. "
             "For each gate_code, show the sum of fare_cents under the label total_fare. "
             "Show one row per ticket_id with tier set to silver. "
             "Display only ticket_id, gate_code, total_fare.")
        c = capture(q)
        self.assertEqual(("gate_code",), c.dimensions)
        self.assertEqual([("sum", "fare_cents", "total_fare")], [(m.function, m.field, m.name) for m in c.measures])
        report = guide(c.to_dict(), question=q)["report"]
        self.assertEqual(["bronze", "silver"], report["include_before_calculation"][0]["values"])
        self.assertEqual({"field": "tier", "value": "silver"}, report["display_after_calculation"])
        self.assertNotIn("report", guide(c.to_dict(), question=q.replace("silver", "gold")))

    def test_grouped_count_is_not_event_output(self):
        q = "Show one row per host with the event count. Return only host, events."
        self.assertNotIn("output_rows", report_context(q, ("host", "events")))

    def test_decline_ambiguous_and_nonpositive_membership(self):
        for q in ("Exclude records marked red or green in label.", "Ignore events tagged valid in stage.",
                  "Keep only events with failed logons.", 'op="records marked x or y in label"',
                  "Show rows where zone is north or queue is low.", "Only rows marked a or b in index."):
            self.assertFalse(list(membership(q)), q)
        self.assertEqual(["api", "db.example.com"], list(membership("Show events where host is api or db.example.com."))[0][2])

    def test_alias_binding(self):
        c = capture("Show the sum of bytes_sent and average response_time as latency by host.")
        self.assertNotIn("latency", [m.name for m in c.measures if m.function == "sum"])
        c = capture("Sum bytes_sent by host as a percentage of all traffic.")
        self.assertNotIn("a", [m.name for m in c.measures])

    def test_derived_output_and_literal_are_distinct(self):
        for kind, path in (("existing field", "Floor"), ("raw JSON value at", "a.c"),
                           ("raw XML attribute at", "Root.Floor{@name}")):
            q = f"Show the {kind} {path} as deck. Show each event. Return only id, deck."
            c = capture(q)
            facts = guide(c.to_dict(), question=q)["report"]
            self.assertEqual(path, facts["requested_source"]["source"])
            self.assertEqual("deck", facts["requested_source"]["output"])

    def test_field_discovery_can_suggest_not_authorize(self):
        from spl_writer_prompt import build_writer_user_payload
        q = "Give me a count by city. Include only deliveries with mode air."
        c = capture(q)
        self.assertFalse(c.population_authority.predicates)
        for compact in (True, False):
            for fields in ([], ["city"], ["mode", "air"], ["mode", "city"]):
                packet = build_writer_user_payload(
                    question=q, planner_output={}, field_bind_output={
                        "field_discovery": {"available_fields": fields}, "field_hints": ["mode"]},
                    analyst_requirement_contract=c.to_dict(), compact=compact, allow_template_fallback=False)
                expected = ([{"field": "mode", "values": ["air"], "status": "advisory_only"}]
                            if fields == ["mode", "city"] else [])
                self.assertEqual(expected, packet["requirement_identifier_guide"].get("candidate_population_filters", []))
                self.assertEqual([], packet["analyst_requirement_contract"]["population_authority"]["predicates"])

    def test_explicit_report_does_not_inherit_unvalidated_template(self):
        from spl_writer_prompt import build_writer_user_payload, build_writer_system_prompt
        q = ("List each event where zone is east or west. Show the existing field region_name as area. "
             "Display only serial_no, area.")
        raw = capture(q).to_dict()
        plan = {"intent": "top_indexes", "selected_tool": "splunk_run_query"}
        system = build_writer_system_prompt(question=q, intent=plan["intent"], analyst_requirement_contract=raw)
        self.assertNotIn("Example 1", system)
        self.assertIn("Copy or rename", system)
        for compact in (True, False):
            packet = build_writer_user_payload(question=q, planner_output=plan, compact=compact,
                                               analyst_requirement_contract=raw)
            self.assertFalse(packet.get("canonical_template_query"))
            self.assertNotIn("intent", packet["approved_plan" if compact else "planner_output"])
        self.assertEqual(plan["intent"], "top_indexes")
        ordinary = build_writer_system_prompt(question="Rank indexes by volume.", intent=plan["intent"])
        self.assertIn("Example 1", ordinary)
        self.assertNotIn("Copy or rename", ordinary)
        self.assertNotIn("Copy or rename", build_writer_system_prompt(question=q+" Later.", analyst_requirement_contract=raw))
