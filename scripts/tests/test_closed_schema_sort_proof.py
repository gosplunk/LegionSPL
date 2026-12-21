"""Missing sort fields are constant only after a proved closed transformation."""
import unittest
from analyst_requirements import _query_sort_specs,build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from scripts.tests.test_native_ranked_field_contract import QUESTION
BASE='search index=audit sourcetype="cloud:audit" | stats dc(principal.id) as principals by operation'
class ClosedSchemaSortProof(unittest.TestCase):
 def check(self,query):
  return evaluate_candidate_intent(build_analyst_requirement_contract(QUESTION),{'query':query,'earliest_time':'2020-01-01T00:00:00Z','latest_time':'2020-01-02T00:00:00Z','row_limit':100},field_strategy={})
 def test_constant_missing_fields_do_not_change_sort(self):
  for key in ('asc','missing_key','Absent.Case'):
   query=BASE+f' | sort principals {key} str(operation) {key} | head 4'
   self.assertEqual(_query_sort_specs(query),[('principals','asc','auto'),('operation','asc','str')])
   self.assertTrue(self.check(query)['passed'],self.check(query)['failures'])
 def test_produced_key_retains_effect_on_precedence(self):
  query=BASE+' | eval asc=operation | sort principals asc operation | head 4 | fields - asc'
  self.assertIn(('asc','asc','auto'),_query_sort_specs(query));self.assertFalse(self.check(query)['passed'])
  query='search index=audit | stats count as principals by operation asc | sort principals asc operation'
  self.assertIn(('asc','asc','auto'),_query_sort_specs(query))
 def test_open_or_unknown_fieldsets_do_not_prove_absence(self):
  for query in ('search index=audit | sort principals asc operation',BASE+' | lookup values.csv operation OUTPUT asc | sort principals asc operation','search index=audit | stats values(*) as * by operation | sort principals asc operation'):
   self.assertIn(('asc','asc','auto'),_query_sort_specs(query))
 def test_meaningful_direction_tie_and_missing_metric_still_fail(self):
  for sort in ('-principals asc operation','principals asc -operation','principals asc','missing_key asc operation'):
   self.assertFalse(self.check(BASE+' | sort '+sort+' | head 4')['passed'])
 def test_future_projection_does_not_retroactively_remove_key(self):
  query=BASE+' | eval asc=operation | sort principals asc operation | table principals operation'
  self.assertIn(('asc','asc','auto'),_query_sort_specs(query))
 def test_terminal_reverse_keyword_is_not_a_missing_field(self):
  for reverse in ('desc','d'):
   query=BASE+' | sort principals operation '+reverse+' | head 4'
   self.assertEqual(_query_sort_specs(query),[('principals','desc','auto'),('operation','desc','auto')])
   self.assertFalse(self.check(query)['passed'])
if __name__=='__main__':unittest.main()
