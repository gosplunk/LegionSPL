"""Expansion B directional IP contract/binding regressions."""
from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements, extract_directional_ip_predicates
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy
from spl_plan_migration import compile_bound_analytical_plan
from spl_runtime_routing import pre_execution_routing

def plan(role, value, op="eq", dim=None):
 return {"version":"1.1","datasets":[{"index":"net","sourcetype":"aws:cloudtrail","filters":[{"semantic_role":role,"operator":op,"value":value}]}],"normalizations":[],"analysis":{"dimensions":[dim] if dim else [],"measures":[{"function":"count","name":"events"}],"pre_aggregation_predicates":[],"post_aggregation_predicates":[],"time_bin":None,"ratios":[],"intersections":[],"ranking":[],"output_fields":([dim] if dim else [])+["events"],"unresolved_requirements":[]},"execution":{"earliest":"-7d","latest":"now","row_limit":100,"materialization":"bounded"}}

def evidence(): return {"sampled_events":100,"populated_events":100,"recognized_events":100,"recognized_distinct":3,"required_literal_hits":0,"observed_values":["10.0.0.1","192.0.2.5","2001:db8::1"]}

class DirectionalIPTests(unittest.TestCase):
 def setUp(self): clear_field_verification_cache()
 def test_capture_ipv4_ipv6_cidr_and_ambiguity(self):
  cases=[("traffic from 10.0.0.5","src_ip","eq","10.0.0.5"),("connections to 2001:db8::1","dest_ip","eq","2001:db8::1"),("source network 10.0.0.0/8","src_ip","cidr","10.0.0.0/8"),("destination CIDR 2001:db8::/32","dest_ip","cidr","2001:db8::/32")]
  for q,r,o,v in cases:
   got=extract_directional_ip_predicates(q); self.assertEqual((got[0].semantic_role,got[0].operator,str(got[0].value)),(r,o,v))
  self.assertEqual(extract_directional_ip_predicates("show events mentioning 8.8.8.8"),())
  self.assertEqual(extract_directional_ip_predicates("from 999.1.1.1"),())
 def resolve(self, question, role, fields, st="aws:cloudtrail"):
  c=build_analyst_requirement_contract(question).to_dict(); p=plan(role,str(c["predicates"][0]["value"]),c["predicates"][0]["operator"]); p["datasets"][0]["sourcetype"]=st
  return resolve_field_strategy(question,{"intent":"aws_cloudtrail_activity","analytical_plan":p},field_bind_output={"intent":"aws_cloudtrail_activity","index_expr":"index=net","sourcetype":st,"role_mappings":{role:list(fields)}},profile={},verifier=lambda *_:set(fields),semantic_value_verifier=complete_semantic_probe_verifier(lambda _:evidence()),analyst_requirement_contract=c)
 def test_direction_requires_scoped_mapping_and_roles_never_substitute(self):
  src=self.resolve("traffic from 10.0.0.50","src_ip",["sourceIPAddress"])
  self.assertEqual(src["roles"]["src_ip"]["binding_status"],"verified")
  verified_dest=self.resolve("traffic to 192.0.2.50","dest_ip",["dstaddr"],"aws:cloudwatchlogs:vpcflow")
  self.assertEqual(verified_dest["roles"]["dest_ip"]["binding_status"],"verified")
  dst=self.resolve("traffic to 192.0.2.50","dest_ip",["destination_ip"])
  self.assertEqual(dst["roles"]["dest_ip"]["binding_status"],"unresolved")
  weak=self.resolve("traffic from 10.0.0.50","src_ip",["src_ip"],"custom:web")
  self.assertEqual(weak["roles"]["src_ip"]["binding_status"],"unresolved")
 def test_compile_exact_cidr_and_fast_path(self):
  q="traffic from 10.0.0.0/8"; strategy=self.resolve(q,"src_ip",["sourceIPAddress"])
  out=compile_bound_analytical_plan(q,plan("src_ip","10.0.0.0/8","cidr"),field_strategy=strategy,require_supported=True)
  self.assertIn('cidrmatch("10.0.0.0/8",src_ip)',out["tool_args"]["query"])
  self.assertTrue(evaluate_candidate_requirements(build_analyst_requirement_contract(q).to_dict(),out["tool_args"],analytical_plan=out["analytical_plan"],field_strategy=strategy)["passed"])
  state={"validation_ok":True,"final_plan":{"source":"analytical_plan_compiler","deterministic_capability":{"families":["simple_count"]}},"field_discovery_output":{"skipped":True},"semantic_coverage_output":{"passed":True},"semantic_candidate_output":{"blocked":False,"selected_candidate":{"validation_decision":"approved"}}}
  self.assertEqual(pre_execution_routing(state,state["final_plan"],review_profile="normal")["primary_path"],"FAST_PATH")
 def test_compiler_composes_exact_ipv6_grouping_top_n_and_distinct_ip(self):
  strategy=self.resolve("traffic from 2001:db8::1","src_ip",["sourceIPAddress"])
  exact=compile_bound_analytical_plan("traffic from 2001:db8::1",plan("src_ip","2001:db8::1"),field_strategy=strategy,require_supported=True)
  self.assertIn('where src_ip="2001:db8::1"',exact["tool_args"]["query"])
  grouped=compile_bound_analytical_plan("Count events by source IP.",plan("src_ip","10.0.0.5",dim="src_ip"),field_strategy=strategy,require_supported=True)
  self.assertIn("stats count as events by src_ip",grouped["tool_args"]["query"])
  top_plan=plan("src_ip","10.0.0.5",dim="src_ip")
  top_plan["analysis"]["ranking"]=[{"field":"events","direction":"desc","limit":10}]
  top=compile_bound_analytical_plan("Top 10 source IPs.",top_plan,field_strategy=strategy,require_supported=True)
  self.assertIn("sort 0 -events",top["tool_args"]["query"]); self.assertTrue(top["tool_args"]["query"].endswith("head 10"))
  distinct_plan=plan("src_ip","10.0.0.5")
  distinct_plan["analysis"]["measures"]=[{"function":"dc","field":"src_ip","name":"distinct_sources"}]
  distinct_plan["analysis"]["output_fields"]=["distinct_sources"]
  distinct=compile_bound_analytical_plan("How many distinct source IPs?",distinct_plan,field_strategy=strategy,require_supported=True)
  self.assertIn("dc(src_ip) as distinct_sources",distinct["tool_args"]["query"])
 def test_wrong_direction_cannot_satisfy_required_source_predicate(self):
  question="traffic from 10.0.0.50"; contract=build_analyst_requirement_contract(question).to_dict()
  strategy=self.resolve(question,"src_ip",["sourceIPAddress"])
  rejected=evaluate_candidate_requirements(contract,{"query":"search index=net sourcetype=aws:cloudtrail dest_ip=10.0.0.50 | stats count"},analytical_plan=plan("src_ip","10.0.0.50"),field_strategy=strategy)
  self.assertFalse(rejected["passed"])
  self.assertIn("REQUIRED_PREDICATE_MISSING:src_ip:10.0.0.50",rejected["failures"])
