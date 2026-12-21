"""Owner-pinned immutable intake; claimed audience/qualification is insufficient."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .contracts import ContractError, Scenario, digest, validate_pool


def oracle_payload(case):
    return {key: case.to_dict()[key] for key in (
        "expected_rows", "columns", "column_types", "ordered", "numeric_tolerance",
        "qualified_zero", "negative_control_receipt", "oracle_kind")}


def load_qualified_manifest(path, *, trusted_sha256, trusted_issuer, audience="development"):
    """Pin bytes obtained through a verified owner channel, outside the payload.

    No HTTP API may grant this trust. Pinning is an operator action; it does not
    turn an offline definition or a model-produced oracle into native authority.
    """
    raw = Path(path).read_bytes()
    if len(raw) > 16 * 1024 * 1024:
        raise ContractError("manifest exceeds controller intake quota")
    if hashlib.sha256(raw).hexdigest() != trusted_sha256:
        raise ContractError("manifest owner trust pin mismatch")
    data = json.loads(raw)
    if set(data) != {"schema_version", "issuer", "audience", "qualification_authority", "cases", "judge_contracts"}:
        raise ContractError("qualified manifest envelope fields invalid")
    if data["schema_version"] != "MODEL_LAB_QUALIFIED_V1" or data["issuer"] != trusted_issuer:
        raise ContractError("unverified manifest identity/version")
    if data["qualification_authority"] != "native_splunk_independent_witness":
        raise ContractError("offline definitions are not qualified native cases")
    if audience not in ("training", "development") or data["audience"] != audience:
        raise ContractError("sealed intake requires separate authorized promotion process")
    cases = [Scenario.from_dict(c) for c in data["cases"]]
    if not cases:
        raise ContractError("empty qualified manifest")
    for case in cases:
        case.ensure_live()
        if case.use_class != audience:
            raise ContractError("forged/mismatched audience")
        if case.oracle_digest != digest(oracle_payload(case)):
            raise ContractError("oracle digest does not match frozen oracle")
    validate_pool(cases)
    return cases, data["judge_contracts"]


JUDGE_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "docs/model-lab/contracts/SCENARIO_V1.schema.json"
JUDGE_SCHEMA_SHA256 = "d48eb39dbef7b93507e5bc5a743d966b5fd433f2d2d113b38048d7e6c9ca1aac"


def validate_judge_mapping(case, contract):
    """Validate explicit owner-supplied mapping; never invent semantic nodes."""
    import jsonschema
    raw = JUDGE_SCHEMA_PATH.read_bytes()
    if hashlib.sha256(raw).hexdigest() != JUDGE_SCHEMA_SHA256:
        raise ContractError("SPLJudge schema identity changed: rebaseline required")
    jsonschema.Draft202012Validator(json.loads(raw)).validate(contract)
    if len(case.indexes) != 1 or len(case.sourcetypes) != 1:
        raise ContractError("SPLJudge V1 mapping supports one source; cross-source native case remains unscreened")
    if (contract["scenario_id"] != case.case_id or contract["request"] != case.prompt or
        contract["split"]["use_class"] != case.use_class or
        contract["environment"]["index"] != case.indexes[0] or
        contract["environment"]["sourcetype"] != case.sourcetypes[0] or
        contract["required_output"]["columns"] != list(case.columns)):
        raise ContractError("SPLJudge/qualified case mapping mismatch")
    return contract
