"""Prove occupied UTC epoch buckets through bin/stats/copy data flow."""
import unittest
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from scripts.tests.test_native_analyst_contract import CASES, args, strategy


class EpochBinPipelineProof(unittest.TestCase):
    def setUp(self):
        self.case = next(case for case in CASES if 'sixhour' in case['id'])
        self.contract = build_analyst_requirement_contract(self.case['question'])
        self.query = 'search index=botsv3 sourcetype="aws:cloudtrail" | bin span=6h _time | stats dc(eventName) as operations by _time | eval bucket_epoch=_time | table bucket_epoch operations'

    def check(self, query):
        return evaluate_candidate_intent(self.contract, args(self.case, query), field_strategy=strategy(self.case))

    def test_supported_bin_options_and_units_preserve_occupied_epoch_bins(self):
        for expression in ['bin span=6h _time', 'bin _time span=6h', 'bin span=360m _time', 'bin _time span=21600s']:
            query = self.query.replace('bin span=6h _time', expression)
            self.assertTrue(self.check(query)['passed'], self.check(query)['failures'])

    def test_fields_retains_internal_time_unless_explicitly_removed(self):
        query = self.query.replace('table bucket_epoch operations', 'fields bucket_epoch operations')
        report = self.check(query)
        self.assertFalse(report['passed'])
        self.assertIn('EXACT_OUTPUT_SCHEMA_MISMATCH', report['failures'])
        self.assertTrue(self.check(query + ' | fields - _time')['passed'])

    def test_nearby_time_alignment_and_source_mutations_are_not_proved(self):
        for old, new in [('span=6h', 'span=1h'), ('span=6h', 'span=1d'),
                         ('span=6h', 'span=6h aligntime=@d+1h'), ('span=6h _time', 'span=6h eventTime'),
                         ('eval bucket_epoch=_time', 'eval bucket_epoch=_time+3600'),
                         ('eval bucket_epoch=_time', 'eval bucket_epoch=eventTime'),
                         ('by _time', 'by eventTime'),
                         ('| bin', '| eval _time=eventTime | bin'),
                         ('| stats', '| bin span=1h _time | stats'),
                         ('| eval bucket_epoch', '| eval _time=0 | eval bucket_epoch'),
                         ('| table', '| eval bucket_epoch=0 | table')]:
            with self.subTest(old=old, new=new):
                self.assertFalse(self.check(self.query.replace(old, new))['passed'])

    def test_population_aggregation_and_projection_still_enforced(self):
        for old, new in [('index=botsv3', 'index=another'), ('dc(eventName)', 'count(eventName)'),
                         ('table bucket_epoch operations', 'table bucket_epoch')]:
            self.assertFalse(self.check(self.query.replace(old, new))['passed'])


if __name__ == '__main__':
    unittest.main()
