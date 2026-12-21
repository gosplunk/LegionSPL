#!/usr/bin/env python3
"""Regression test for the selectable Agentic investigation entrypoint."""

from __future__ import annotations

import inspect
import unittest

from langgraph_agentic_soc import run_agentic_investigation


class AgenticEntryTests(unittest.TestCase):
    def test_active_question_is_initialized_before_case_bootstrap(self) -> None:
        source = inspect.getsource(run_agentic_investigation)
        bootstrap = source.index("graph_case_state = bootstrap_graph_case_state(")
        normal_assignment = source.index("active_question = root_question")
        continuation_assignment = source.index("active_question = requested_question")
        self.assertLess(normal_assignment, bootstrap)
        self.assertLess(continuation_assignment, bootstrap)


if __name__ == "__main__":
    unittest.main()
