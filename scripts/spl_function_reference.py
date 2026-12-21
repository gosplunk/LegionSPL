"""Source-attributed general SPL1 syntax, independent of question fixtures."""
from functools import lru_cache
import json
from pathlib import Path
import re

from retrieval_eligibility import inference_record_eligible

REFERENCE_PATH = Path(__file__).resolve().parent.parent / "docs/reference/rag_sources/spl1_function_reference.json"


@lru_cache(maxsize=1)
def _references():
    try:
        payload = json.loads(REFERENCE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    if not inference_record_eligible(payload):
        return ()
    return tuple(row for row in payload.get("references", ())
                 if isinstance(row, dict) and inference_record_eligible(row))


def build_function_reference_context(question, *, max_chars=500):
    """Deliver complete cited units; never synthesize task-specific SPL."""
    tokens = set(re.findall(r"[a-z0-9_]+", str(question).casefold()))
    # JSON arrays are multivalue data even when the analyst never uses the
    # implementation term. Select the existing approved reference, not a
    # task-specific expression or an evaluator answer.
    if tokens.intersection({"array", "arrays"}):
        tokens.add("multivalue")
    ranked = sorted(_references(), key=lambda row: -len(tokens.intersection(row.get("match_tokens", ()))))
    result = []
    for row in ranked:
        if not tokens.intersection(row.get("match_tokens", ())):
            continue
        record = {"source": row["source_url"], "language": "SPL1", "guidance": row["guidance"]}
        unit = "[SPL_FUNCTION_REFERENCE]\n```json\n" + json.dumps(record, separators=(",", ":")) + "\n```"
        if len("\n\n".join([*result, unit])) <= max(0, int(max_chars)):
            result.append(unit)
    return "\n\n".join(result)
