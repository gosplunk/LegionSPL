#!/usr/bin/env python3
"""Run the frozen Granite 30B capacity ceiling with Ollama thinking disabled."""

from __future__ import annotations

import run_spl_writer_intelligence_granite30b_capacity_v2 as runner


EXPERIMENT = "SPL_WRITER_INTELLIGENCE_GRANITE30B_CAPACITY_CEILING_V3"
RUN_LABEL = "granite30b-v3"
CONFIG_NAMES = {
    "a": "GRANITE30B_V3_NATIVE",
    "b": "GRANITE30B_V3_SPL_SKILL_RAG",
    "c": "GRANITE30B_V3_SPL_AND_WORKSPACE_RAG",
    "d": "GRANITE30B_V3_SPL_WORKSPACE_RAG_PLUS_REPAIR",
}
SERVING_PROFILE = {
    **runner.SERVING_PROFILE,
    "profile": "30B_SERVING_PROFILE_V3",
    "thinking_control": "disabled",
    "top_level_think": False,
}
OUTPUTS = {
    "serving": runner.OUT_DIR / "granite30b_v3_qualification.json",
    "smoke": runner.OUT_DIR / "granite30b_v3_smoke.json",
    "a": runner.OUT_DIR / "granite30b_v3_a_native.json",
    "b": runner.OUT_DIR / "granite30b_v3_b_skill_rag.json",
    "c": runner.OUT_DIR / "granite30b_v3_c_workspace_rag.json",
    "d": runner.OUT_DIR / "granite30b_v3_d_repair.json",
    "manifest": runner.OUT_DIR / "granite30b_v3_capacity_manifest.json",
}

# V3 is write-once and verifies the prior serving evidence and bakeoffs too.
PRIOR_ARTIFACTS = {
    "granite30b_v2_serving": (
        runner.OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_serving_diagnostic.json",
        "4a33cb740e9918bcfabd712f20f44a9fa0dd3e9f994f0b3be20b950be663f8f1",
    ),
    "granite30b_v2_manifest": (
        runner.OUT_DIR / "spl_writer_intelligence_v1_granite30b_v2_capacity_manifest.json",
        "0dcf0f5c43920f381483c19d8eaff4fbca5b933f906128039455ce66009f7ff5",
    ),
    "broad_writer_bakeoff_manifest": (
        runner.ROOT / "artifacts/benchmark/writer_bakeoff_v1/writer_bakeoff_v1_manifest.json",
        "bba65681802c9960b90215a2e4772ea25fb9bc89977d7330011927024b443b9a",
    ),
    "starcoder2_bakeoff_manifest": (
        runner.ROOT / "artifacts/benchmark/writer_bakeoff_starcoder2_v1/writer_bakeoff_starcoder2_v1_manifest.json",
        "03e7cac01dc4b50aafc2b46ae6092b2a58875aa9b56a35536e95c47439654b4f",
    ),
}


def configure_runner() -> None:
    """Apply V3-only settings in the dedicated experiment process."""
    runner.EXPERIMENT = EXPERIMENT
    runner.RUN_LABEL = RUN_LABEL
    runner.CONFIG_NAMES = dict(CONFIG_NAMES)
    runner.SERVING_PROFILE = dict(SERVING_PROFILE)
    runner.OUTPUTS = dict(OUTPUTS)
    runner.V1_ARTIFACTS.update(PRIOR_ARTIFACTS)


if __name__ == "__main__":
    configure_runner()
    raise SystemExit(runner.main())
