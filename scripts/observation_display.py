"""Establish the requested form of the displayed answer independently of an SPL proposal."""
from spl_prompt_packets import make_prompt_packet


DISPLAY_FORMS = {
    "member_names": "Display the identities making up a group, beyond naming the group itself.",
    "original_records": "Display individual supporting occurrences from the original data.",
    "period_counts": "Display separate counts for different time periods within the investigation.",
    "difference": "Display a numerical difference between two quantities.",
    "percentage": "Display a share expressed as a percentage."
}

SYSTEM = """Read the analyst's words to determine what the final answer must display.
For each listed form, cite a statement ID that requests it, or select absent.
A window for a search alone does not ask for counts in separate periods. Ranking by a
quantity alone does not ask for subtraction. Give member_names when the analyst wants to
see the identities that contribute to a group. Counting different identities alone does
not ask to display their names. An individual supporting record is one occurrence, not
a list of different values. Use the analyst's reply when it changes the objective."""


def read_display(state, tag, role, call):
    from observation_planning import _enum, _object, _statements
    context = state.get("clarification_context") or {}
    original = context.get("original_question") or context.get("model_first_objective") or state["question"]
    reply = context.get("response")
    phrases = list(_statements(original))
    if reply:
        phrases.extend(_statements(reply))
    statements = {f"s{i}": value for i, value in enumerate(phrases, 1)}
    packet = make_prompt_packet("planner", SYSTEM, {"analyst_statements":statements, "answer_forms":DISPLAY_FORMS})
    if not packet.manifest["within_budget"]:
        raise ValueError("The requested answer form exceeded the planner's context budget.")
    reference = _enum(["absent", *statements])
    proposal = call(model=tag, call_role=role, system_prompt=SYSTEM, user_payload=packet.payload,
                    context_manifest=packet.manifest, response_schema=_object(dict.fromkeys(DISPLAY_FORMS, reference)),
                    strict_response=True)
    if (not isinstance(proposal, dict) or set(proposal) != set(DISPLAY_FORMS) or
            any(not isinstance(ref, str) or (ref != "absent" and ref not in statements)
                for ref in proposal.values())):
        raise ValueError("The planner could not ground the requested answer form in the analyst's statements.")
    citations = {key: statements[ref] for key, ref in proposal.items() if ref != "absent"}
    return {"model": tag, "role": role, "statements": statements, "proposal": proposal, "citations": citations,
            "required": {key: key in citations for key in DISPLAY_FORMS}}


def check_display(spec, required):
    functions = {metric["function"] for metric in spec["aggregates"]}
    derived = {calc["function"] for calc in spec.get("calculations", [])}
    if required["member_names"] and "values" not in functions:
        raise ValueError("The analyst requested the member identities in the result. Counts alone omit them.")
    if required["original_records"]:
        raise ValueError("An aggregate table cannot supply the requested individual original records.")
    if required["period_counts"] and {m.get("period") for m in spec["aggregates"]
                                      if m["function"] == "count_period"} != {"first_half", "second_half"}:
        raise ValueError("The requested period counts need distinct verified intervals.")
    for form, function in (("difference", "difference"), ("percentage", "percent")):
        if required[form] != (function in derived):
            raise ValueError(f"The proposed {form} column disagrees with the requested answer form.")
