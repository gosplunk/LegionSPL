"""An absent model answer must reach the native failure boundary unchanged."""
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import langgraph_multi_model_soc as mm
from ollama_client import OllamaResponseError


@pytest.mark.parametrize("error", [
    OllamaResponseError("ollama_output_budget_exhausted"),
    ValueError("expected_json_object_received_array"),
    TimeoutError("writer deadline expired"),
])
def test_writer_failure_is_not_repaired_as_an_empty_unsafe_query(error):
    state = {
        "question": "Count events by host in index=foo over the last 7 days.",
        "planner_output": {"selected_tool": "splunk_run_query"},
    }
    with patch.object(mm, "_preferred_analytical_candidate", return_value=(None, {})), patch.object(
        mm, "_template_override_mode", return_value="never"
    ), patch.object(mm, "retrieve_saved_query_shortcut", return_value={}), patch.object(
        mm, "RAG_ENABLED", False
    ), patch.object(mm, "_call_ollama_json", side_effect=error) as generation, patch.object(
        mm, "_revise_writer_if_invalid"
    ) as repair:
        with pytest.raises(type(error)) as raised:
            mm.writer_node(state)
    assert raised.value is error
    assert generation.call_count == 1
    repair.assert_not_called()


@pytest.mark.parametrize("streaming", [True, False])
def test_failed_writer_proposal_survives_graph_exception_boundary(streaming):
    class App:
        def invoke(self, *args, **kwargs):
            error = ValueError("invalid writer plan")
            error.writer_candidate_provenance = {"write_plan": {"invalid": True}}
            raise error

        def stream(self, *args, **kwargs):
            yield ("values", {"question": "q", "supported": True})
            self.invoke()

    with pytest.raises(ValueError) as raised:
        mm._invoke_multi_model_graph(App(), {"question": "q"}, progress_cb=(lambda *a: None) if streaming else None)
    assert raised.value.last_state["raw_writer_output"] == {"write_plan": {"invalid": True}}
