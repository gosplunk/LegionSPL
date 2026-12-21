"""Per-source native field selections that must agree when resuming Chat.

Only names the normal field strategy selected AND verified in a live source
probe. Candidate fields, profile hints, semantic outcomes, and sample values
cannot become binding authority through this path.
"""
from copy import deepcopy
from domain_investigation import FIELD


def _key(item):
    return (item["index"], item["sourcetype"], item["role"])


def verified_bindings(strategy):
    bindings = {}
    for role, detail in (strategy.get("roles") or {}).items():
        if detail.get("classification") != "native":
            continue
        fields = detail.get("trusted_fields", [])
        for evidence in detail.get("evidence", []):
            if not (evidence.get("trusted") is True and evidence.get("exists") is True
                    and evidence.get("source") == "live_index_sourcetype_probe"
                    and evidence.get("index") and evidence.get("sourcetype")
                    and evidence.get("field") in fields):
                continue
            field = evidence["field"]
            if isinstance(field, str) and FIELD.fullmatch(field):
                key = (evidence["index"], evidence["sourcetype"], role)
                bindings.setdefault(key, set()).add(field)
    return [{"index": index, "sourcetype": source, "role": role,
             "fields": [name for name in strategy["roles"][role]["trusted_fields"] if name in fields]}
            for (index, source, role), fields in sorted(bindings.items())]


def check_bindings(state):
    expected = (state.get("clarification_context") or {}).get("verified_bindings") or []
    current = {_key(row): row for row in verified_bindings(state.get("field_strategy_output") or {})}
    for required in expected:
        fresh = current.get(_key(required))
        if fresh != required:
            return {"expected": required, "current": fresh}
    return {}


def binding_question(conflict):
    prior, current = conflict["expected"], conflict["current"]
    role = prior["role"].replace("_", " ")
    scope = prior["index"] + "/" + prior["sourcetype"]
    earlier = ", ".join(prior["fields"])
    prompt = f"For {scope}, I could not confirm the earlier {role} field selection ({earlier})."
    if current:
        label = "Use " + ", ".join(current["fields"]) + " for " + role
        return {"prompt": f"Which field should I use for {role} now that I can no longer verify {earlier}?",
                "choices": [{"id": "current_fields", "label": label}], "label": role.capitalize()}
    return {"prompt": prompt + " Which field should represent " + role + " in this source?"}


def remember_bindings(state):
    if not (state.get("semantic_clarification") or {}).get("required"):
        return {}
    old = (state.get("clarification_context") or {}).get("verified_bindings") or []
    current = verified_bindings(state.get("field_strategy_output") or {})
    if not old and not current:
        return {}
    # Retain the earlier identity until the analyst explicitly selects a change.
    all_roles = {_key(row): row for row in [*current, *old]}
    return {"verified_bindings": list(all_roles.values()), "binding_conflict": check_bindings(state)}


def revised_bindings(spec, answer):
    conflict = spec["binding_conflict"]
    current = conflict.get("current")
    if current and answer == binding_question(conflict)["choices"][0]["label"]:
        replacement = current
    elif not current and FIELD.fullmatch(answer):
        # A typed field is a requirement for a new probe, not an approval.
        replacement = {**conflict["expected"], "fields": [answer]}
    else:
        return None
    return [deepcopy(replacement if _key(row) == _key(replacement) else row)
            for row in spec["verified_bindings"]]
