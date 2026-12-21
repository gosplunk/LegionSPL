# Model Lab operator walkthrough

> Scope: recorded inventory, hardware and measurements reflect the documented lab run. Check the saved assignments and installed inventory on your own provider before using these results.

The controller is implemented and locally testable. **Real base-versus-QLoRA native acceptance remains BLOCKED.** No production service or GPU worker was deployed by this campaign. HANDOFF.md owns current status; INTEGRATION_EVIDENCE.md records verified remote identities and access gaps.

## Independent acceptance and recovery

Use the repository virtual environment. The controller uses the Python standard library; reviewed SPLJudge mapping uses the existing pinned `jsonschema`. Browser tests use installed Playwright/Chromium. Torch, Transformers, PEFT and bitsandbytes belong only on an allocated external worker.

```bash
cd /home/operator/LegionSPL
make model-lab-tests
make model-lab-smoke
```

Smoke creates a new artifact directory, evaluates a synthetic base/adapter through the actual controller/SQLite ledger, rejects wrong and false-zero results, crashes an owned worker after a claim, starts/stops two actual authenticated API processes and verifies receipt hashes after recovery. It records `evidence_source=simulation`, zero comparable native pairs, native acceptance BLOCKED and INSUFFICIENT_EVIDENCE. Existing evidence cannot be overwritten. This validates plumbing, not model/native quality.

Inspect persisted evidence without inference or searches:

```bash
.venv/bin/python -m spl_qlora_model_lab --db artifacts/model_lab/acceptance-e52f874-20261024/simulation.sqlite3 status
.venv/bin/python -m spl_qlora_model_lab --db artifacts/model_lab/acceptance-e52f874-20261024/simulation.sqlite3 report simulation-step-100-run
```

Changed evaluator source changes the frozen grader fingerprint. Historical receipts remain immutable; mixed-grader comparisons are rejected and require paired reruns. Preserve intermediate smoke ledgers as timestamped evidence; create a new directory after contract changes.

## Isolated service lifecycle

All endpoints on **127.0.0.1:8798** require server-only `MODEL_LAB_TOKEN` (24+ characters). Keep credentials in protected `config/ui.env` or the established service environment; never commit or print them. No existing tokens were changed. Production Splunk endpoints/credentials are not imported automatically.

With the protected environment loaded:

```bash
.venv/bin/python -m spl_qlora_model_lab --db artifacts/model_lab/ledger.sqlite3 serve
```

This starts API-only. SIGTERM/Ctrl-C stops it. A restart opens the same WAL ledger, recovers expired/known-dead leases and preserves receipts. Dead leases project RECOVERY_REQUIRED; stale workers cannot commit after recovery/pause/cancel. Active tasks renew leases during bounded external requests. Only SIDs returned by this controller may be cancelled. Server-side auto-cancel bounds jobs if a crash precedes SID persistence.

```bash
.venv/bin/python -m spl_qlora_model_lab --db artifacts/model_lab/ledger.sqlite3 recover
.venv/bin/python -m spl_qlora_model_lab --db artifacts/model_lab/ledger.sqlite3 work-once
```

`work-once` requires a verified external worker; `serve --execute` enables one durable execution loop. Infrastructure retries end INCONCLUSIVE after three attempts. Repeated abandoned leases become BLOCKED. Resume retains retry history; exhausted abandoned tasks need a new run, not an unlimited reset. Pause/cancel fences results immediately while the bounded external call finishes. Nothing launches training or switches production models.

The **uninstalled** [systemd example](https://github.com/gosplunk/LegionSPL/blob/main/deploy/model-lab/legion-model-lab.service) has CPU/memory/restart limits and API-only defaults. Create its dedicated state directory owned by `operator:devshare` before installation. Credentials are read-only. No unit was installed/enabled, and the live app was not restarted.

Writes check a 512 MiB disk reserve and 1 GiB SQLite/WAL quota. Exhaustion reports protected_pause; no evidence/checkpoints are deleted. Archive through SQLite's backup API before moving evidence; never copy an open database without its WAL or delete WAL files. UI receipt pages carry bounded previews plus complete-row digests/counts; the ledger retains original results.

## Explicit interface configuration

| Purpose | Protected environment | Required trust |
| --- | --- | --- |
| Controller/UI | `MODEL_LAB_TOKEN`, optional `MODEL_LAB_URL` | Same server-only token; UI default `http://127.0.0.1:8798`. Compose passthrough exists. |
| Lab scope | `MODEL_LAB_INDEXES` | Comma-separated exact lab names; empty denies all. |
| Worker | `MODEL_LAB_WORKER_URL`, `MODEL_LAB_WORKER_TOKEN`, optional `MODEL_LAB_WORKER_CA` | Verified HTTPS or authorized loopback tunnel; exact worker/inference/checkpoint attestation. |
| Native | `MODEL_LAB_SPLUNK_URL`, `MODEL_LAB_SPLUNK_TOKEN`, `MODEL_LAB_SPLUNK_CA` | Trusted `.122:8089` TLS identity and scoped read-only lab principal. No insecure fallback. |
| Fast judge | `MODEL_LAB_JUDGE_URL`, `MODEL_LAB_JUDGE_TOKEN`, optional `MODEL_LAB_JUDGE_CA` | Approved authenticated bridge to `.246` loopback **8796**; verified health/version/schema. **8797 is unrelated.** |

SPLJudge's raw loopback listener is not this bridge's authentication service. An owner-approved authenticated proxy/tunnel is still required. A bearer header to an unverified endpoint is insufficient. HTTP is accepted only on explicitly configured loopback worker/judge tunnels. Redirects are rejected, with no cross-origin credential forwarding.

Native execution forces absolute time bounds, exact source/index/fixture-tenant guards and a read-only command allowlist, with 20-second/1,000-row limits. It verifies Splunk version, complete job state, row counts and field schema; partial/finalized/preview/warning results cannot pass. Qualified REST types decode numeric strings without losing large integers. Unrepresentable decimals produce scorer conflict, not model failure. Internal Splunk runtime-type inference is not claimed. Comparisons preserve duplicates, declared ordering, nulls, multivalue ordering and declared numeric tolerance.

Job behavior follows the [official Splunk search endpoint reference](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.2/search-endpoints/search-endpoint-descriptions). Syntax attribution remains unverified: generic failed jobs are infrastructure inconclusive until reviewed parser diagnostic mapping is qualified. Unqualified read-only commands yield SCREENED_ONLY/UNTESTED; unsafe/indirect/uninspectable scopes are rejected. Advanced families stay uncovered until policy, fixtures and oracles are qualified.

## Qualified owner intake

`.135` owns fixture qualification. This adapter envelope **does not assert the factory's current consumer schema**; live intake needs an owner-reviewed mapping. Current access is denied, and the staged documentation export has no native authority.

Obtain a JSON envelope with exactly:

```text
schema_version: MODEL_LAB_QUALIFIED_V1
issuer: independently verified owner identity
audience: training OR development
qualification_authority: native_splunk_independent_witness
cases: Scenario.to_dict() objects
judge_contracts: case ID -> reviewed SCENARIO_V1 object (may be empty)
```

Cases freeze benchmark/fixture/oracle digests, qualification/witness receipt, anchor/expiry, absolute time, exact scope, fields, operation/environment/template/source/entity/seed lineage, Splunk/TA versions and independently typed expected rows. Oracle hash is canonical SHA-256 of `intake.oracle_payload(case)`. Zero expectations need independent negative-control receipts. Optional `field_schema` freezes type/nullability/extraction origin/evidence; `source_provenance` carries owner evidence. Missing metadata stays unknown.

Get the exact byte SHA-256 **independently from the owner**. Hashing an unqualified export or self-declaring qualified flags creates no native authority.

```bash
.venv/bin/python -m spl_qlora_model_lab import-pool owner-development.json \
  --trusted-sha256 OWNER_VERIFIED_SHA256 --trusted-issuer OWNER_VERIFIED_IDENTITY
```

Intake rejects bad pins, oracle drift, expiry, forged audience, out-of-scope indexes and cross-split lineage/near-duplicate leakage. Sealed promotion/confirmation intake remains blocked pending its separate authorized process. Worker prompts never include oracle rows or witness answers. SPLJudge V1 maps one source/index; multi-source native cases can remain explicitly unscreened instead of inventing graphs.

## Worker-local completed checkpoint publication

Do not run GPU commands on Jupiter until a substantive checkpoint exists and its bounded allocation is authorized. No eligible adapter was found. The publisher reads/hashes stable worker files and atomically writes small readiness metadata outside the model directories; it never transfers weights to the Pi or interrupts training.

Freeze `InferenceContract` JSON: exact Jinja chat template/system prompt/tokenizer revision, engine `transformers-peft`, quantization `bf16` or `nf4-bf16-double`, max context, worker identity and explicit decoding (`seed`, `max_new_tokens`, boolean `do_sample`, relevant controls). Hardware includes `gpu_name` and exact `runtime_versions` **torch, transformers, peft, cuda**. Base/adapter inference must be identical. CUDA device is explicit; remote code, pickle loading and model downloads are disabled.

Checkpoint metadata contains ID, immutable base repo/revision, completion timestamp, step, elapsed hours/resources, and dataset digest/LoRA recipe (`r`, `alpha`, `dropout`, `modules`) for adapters. Baseline uses step zero. The publisher computes artifact/inference/tokenizer/readiness digests. Verified Jupiter base revision: `489cb97981b8654bcfcf30ce1f94ed1b62e07b53`; historical hashes need fresh readiness verification.

```bash
python -m spl_qlora_model_lab.worker publish \
  --base-path OWNED_LOCAL_BASE --adapter-path COMPLETED_LOCAL_ADAPTER \
  --inference-json frozen-inference.json --checkpoint-json step-metadata.json \
  --output step-readiness.json
python -m spl_qlora_model_lab.worker serve base-readiness.json step-readiness.json --device cuda:0
```

Omit adapter path for baseline publication. Dedicated immutable safetensors directories are required; symlinks, pickle fallbacks, new/changed/unlisted files, partial readiness and recipe/base mismatch are rejected. The worker binds loopback8799, requires its protected token, and needs an authorized verified proxy/tunnel for remote use. Actual GPU engine execution is UNVERIFIED; tests use tiny fake artifacts and a fake engine.

Transfer only frozen inference/checkpoint JSON metadata through an approved channel; use `register-inference FILE` and `register-checkpoint FILE` on the controller. Worker-local paths confer no controller loading authority. Every inference call checks the exact registered digest.

## Paired campaigns, advice and UI

Campaign JSON: `{id,name,baseline_id,benchmark_id}`. Run JSON: `{id,campaign_id,checkpoint_id,case_ids}`. Register using `create-campaign FILE` / `create-run FILE` or Admin UI. Population, fixture realization, base, inference, benchmark and grader must match. Changed populations need new campaigns; renewed fixtures need paired reruns.

Default coverage is the full SME operation matrix, with at least **100 native pairs and 10 independent template/source lineage groups**. The group threshold is an explicit conservative initial policy, not an empirical guarantee. Paired bootstrap resamples connected lineage groups, not independent-looking repeated seeds. Missing/unsafe/screened/simulated/infrastructure results stay outside native accuracy.

An explicitly reviewed narrower study may register CLI-only immutable coverage policy **before any run** with `register-coverage-policy FILE`: `campaign_id`, `required_operations`, `reviewed_by`, `review_reference`. Advice is labelled `reviewed_subset` and cannot claim full SME competence. HTTP cannot approve this policy. `register-health FILE` freezes checkpoint ID, observation timestamp and boolean health/integrity/compute flags. Advice never executes: CONTINUE, PAUSE, CURRICULUM_REVIEW, REVERT_TO_BEST, STOP, INSUFFICIENT_EVIDENCE. Revert/stop need repeated eligible windows and integrity/compute evidence; all checkpoints are retained.

Curriculum briefs reference training-pool IDs and operation families only. Development answers and sealed patterns are excluded. New examples require independent qualification and authorized dataset review.

`/model-lab` is administrator-only, with same-origin bounded mutations and no browser-visible service token. Current deployed image does not yet contain this route. Chromium validation used the actual session handler, controller and SQLite on isolated servers; see UI_VALIDATION.md. Future application deployment must coordinate with the active production acceptance owner; this campaign made no deployment.
