"""Repair input fidelity, independent of model output and evaluation corpora."""
import unittest

from query_policy import validate_query_args
from spl_query_repair import _normalize_query_args


class ForensicRepairTests(unittest.TestCase):
    def test_valid_tstats_survives_normalization(self):
        query = "| tstats count where index=demo by host"
        original = dict(query=query, earliest_time="-1h", latest_time="now", row_limit=10)
        self.assertTrue(validate_query_args(original)[0])
        self.assertEqual(_normalize_query_args(original), original)

    def test_valid_event_search_survives_normalization(self):
        query = "search index=demo | stats count by host"
        original = dict(query=query, earliest_time="-1h", latest_time="now", row_limit=10)
        self.assertEqual(_normalize_query_args(original), original)

    def test_normalization_does_not_authorize_writes(self):
        candidate = _normalize_query_args(dict(query="| outputlookup fixture.csv"))
        self.assertFalse(validate_query_args(candidate)[0])


if __name__ == "__main__":
    unittest.main()
