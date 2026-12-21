# Changelog

## 2.0.2 · December 21, 2026

- Reuse Gemma 4 31B for Peer Reviewer 2 and Continuation Reviewer. The default investigation stack now needs five distinct tags. [Upgrade notes](docs/project/v2_0_2.md)

## 2.0.1 · December 21, 2026

- Updated the expected model stack, role defaults and installation guidance. See [release notes](docs/project/v2_0_1.md).

## 2.0.0 · December 21, 2026

- Replaced false first-launch alerts with a link to Connections. Saved connection and refresh failures still raise alerts.
- Marked Ask Model as unassigned before provider setup.
- Recaptured login, investigation, model and environment screens. See [upgrade steps](docs/project/v2_0_0.md).

## December 21, 2026 · Public source refresh

- Updated the investigation workspace, model assignments and environment configuration.
- Improved scoped event counts, report field selection and handling of a single JSON-fenced SPL response.
- Added a first-investigation walkthrough and screenshots captured on a clean instance.


## v1.5.3

- added **GitHub Pages documentation site** at `https://gosplunk.github.io/LegionSPL/` because GitHub blob preview links were failing for operators
- added MkDocs build workflow (`.github/workflows/publish-docs.yml`) publishing `docs/` on every `main` push
- added root **`SETUP.md`** copy of the Initial Setup Guide for clone-only reading (`less SETUP.md`)
- removed dev-only `docs/images/screenshots/verify-scheduler/` artifacts and fixed remaining broken doc cross-links

## v1.5.2

- added **Internal SPL** and **Linux SPL** benchmark programs with oracle JSON corpora, discover/card scripts, offline gates in `make check`, and live template/multimodel harnesses (`docs/project/internal_spl_benchmark.md`, `docs/project/linux_spl_benchmark.md`)
- added **ten-domain SPL learning loop** (`make ten-domain-learning-loop`) with expanded lab ingest, per-domain scoring, and autonomous fix dispatch (`artifacts/spl_autonomy/ten_domain_loop/`)
- hardened **LangGraph writer path**: template bypass before analytical plans, intent contract rejects invalid stats+table shapes, Linux/internal domain oracle short-circuits
- added **MCP pipeline router** (deterministic vs LLM-assisted chat) with regression tests
- added **Docker deploy contract** (`scripts/docker_deploy.py`, `agtsmith-docker-build` skill, compose NVIDIA overlay)
- added **saved query library**, **domain embedding RAG** index builders, and operational SPL offline Makefile target
- **Splunk app wrapper** under `splunk_app/agent_smith/` for native Splunk Web embedding (fork packaging)
- Makefile **`PYTHON_BIN`** fallback so benchmark targets run in Docker (python3) and host `.venv` interchangeably
- host-side **SPL quality tracker** console (`make spl-quality-tracker`, port 8791)—not in Docker sidecar
- Phase 3 internal expansion documented and deferred (`docs/project/internal_spl_phase3.md`)

## v1.5.1

- promoted **`TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M`** as the default **planner** after the 24-model RTX 1000 Ada bake-off (Ministral-3B-Reasoning; **`ministral-3:3b`** fallback via `OLLAMA_MODEL_QUERY_PLANNER_FALLBACK`)
- kept **`granite4:3b`** as the default SPL **writer** and repair model (94.83 MCP hardening, 94.4 offline RAG)
- planner calls now use Ollama **`/api/chat`** with `format: json`; LangGraph tries primary planner then fallback before deterministic template fallback
- shared structured Ollama helper in `ollama_client.py`; updated `config/ui.env`, Control Center defaults, Makefile `model-show`, and operator docs

## v1.5.0

- promoted **`granite4:3b`** (US / IBM) as the default SPL writer and repair model after the RTX 1000 Ada bake-off (94.83 MCP hardening, 94.4 offline RAG score)
- shifted peer reviewers to **`gemma3:4b`** (US / Google); security, evidence, continuation, and summary remain **Foundation-Sec-8B** (US / Foundation)
- centralized v1.5 model defaults in `scripts/runtime_config.py` with documented `LEGACY_V14_*` rollback constants for the prior Qwen + DeepSeek profile
- updated `config/ui.env.example`, Control Center model defaults, Makefile `model-show`, and operator docs for the US-primary stack

## v1.4.2

- fixed first-run bootstrap detection so fresh deployments with `SOC_UI_AUTH_INITIALIZED=0` or example placeholder passwords always land on `/setup/first-run` instead of a login screen with unknown credentials
- hardened local Splunk MCP token minting for Splunk MCP Server 1.x encrypted tokens and corrected token parsing when values contain base64 `=` characters
- improved same-host Docker deploy connectivity by using host networking for the controller container and exposing PostgreSQL on `127.0.0.1:5432`

## v1.4.1

- refined the SPL Asset Repository into a cleaner scan-first analyst workspace with a stable two-column layout, stronger visual hierarchy, and better lower-page composition
- replaced always-open SPL code boxes in `/spl-assets` with preview-first disclosure so full SPL, rationale, fit, and review controls are revealed intentionally instead of cluttering the table
- modernized the row-level `View full SPL` control so it matches the command-surface treatment used elsewhere in the `v1.4.x` UI
- tightened release readiness by isolating MCP demo-mode and Splunk Web handoff regression tests so the full UI bundle remains green when the suite is run together
- updated release metadata and operator-facing documentation for the `v1.4.1` patch line

## v1.4.0

- changed MCP chat so the primary path is now LLM-assisted instead of deterministic-template-only, while still preserving deterministic MCP as an explicit fallback mode
- added more visible MCP execution controls for `LLM-Assisted` vs `Deterministic` query generation and `Live Mode` vs `Demo Mode` dataset scope
- redesigned the Investigation UI around a single decision-first center column with an `Answer Card`, `Confidence + Why`, one dominant `Primary Next Action`, concise evidence, and inline SPL validation
- reduced analyst cognitive load by demoting the left rail into a mirror of the staged follow-up and downgrading rerun behavior so it no longer competes with the primary continue action
- made saved IOC values in evidence and the Investigation Timeline actionable so analysts can stage the best preserved pivot directly from returned evidence instead of copying values by hand
- improved saved investigation continuity and pivot explanation so reopened cases clearly state what changed from the prior step, why the next move is best, and when not to continue
- strengthened environment-aware query grounding and ranking so failed-login investigations prefer authoritative auth sourcetypes and do not inherit irrelevant web-domain rewrites
- added portable intent playbooks and regression coverage for deeper pivots across credential abuse, privilege escalation, endpoint DNS or network activity, web hunting, and cloud API identity activity
- improved the `/learning` SPL Optimization workflow with clearer run-state visibility, change summaries, pending review, approved asset tracking, and stronger operator guidance
- refreshed the documentation set with stable `v1.4.0` release highlights and operator-facing upgrade notes

## v1.0.0

- first public release of A.G.E.N.T. Smith
- Docker-first deployment flow with first-run bootstrap
- controller-hosted LangGraph orchestration with bounded Splunk MCP retrieval
- configurable primary inference host and optional edge helper
- runtime validation, dependency checks, and live MCP probe in the UI
- architecture, setup, and operator documentation aligned to the current product state

## v1.0.1

- local guarded Linux-auth grounding improvements
- local working clone on 8788 for learning and personalization design

## v1.1.0

- added guarded local learning with a dedicated Control Center page, pending/approved/stale state, and model-driven candidate generation
- improved Linux auth, Windows auth, Apache, and cross-platform failed-login investigation quality
- added async local-learning status, progress, and run-log visibility in the UI
- improved Investigation UI sample-result rendering so it matches working MCP query behavior more reliably
- added pilot benchmark pack generation and a full-pipeline hardening benchmark runner
- validated core live-environment and BOTSv3 benchmark slices to pilot-ready quality locally

## v1.2.0

- redesigned the Investigation UI into a desktop-first two-column workspace with a sticky left control rail and dominant right results area
- improved investigation usability with a dedicated Pivot Drawer, clearer follow-up actions, hidden-by-default advanced controls, and collapsed SPL sample results
- added richer ATT&CK investigation support including hover definitions, ATT&CK pivots, progression hints, persisted ATT&CK bundles, and `Run This Follow-Up` actions
- added model-backed ATT&CK validation using `Foundation-Sec-8B-Reasoning` as a second-pass ATT&CK reviewer layered on top of deterministic mappings
- improved investigation state handling so in-progress runs show pending status and zero-row runs produce a bounded no-evidence outcome instead of a misleading investigation narrative
- added ATT&CK logic benchmark generation and validation for BOTSv3-oriented investigation logic coverage
- added built-in HTTPS support for the web UI when a cert and key are provided
- masked the Splunk bearer token in Configuration and preserved it server-side without rendering it back in plain text
- sanitized repo defaults and shipped logic to remove hardcoded environment URLs and local-environment learning assumptions before publish

## v1.2.1

- aligned the live investigation runtime to the saved role model assignments instead of falling back to process defaults
- moved security review, evidence review, continuation review, and final summary to `Foundation-Sec-8B-Reasoning` while keeping `Qwen` for planning and `deepseek-coder-v2:lite` for SPL generation and repair
- updated architecture docs, runbooks, model strategy guidance, and investigation graphs to reflect the split-role model pipeline
- added a canonical next-release planning document for `v1.3.0`, including the planned persistent follow-up context enhancement for standard pivots
- fixed the runtime configuration save flow so host changes persist cleanly without leaving the UI stuck on `Saving...`
- verified remote Ollama host validation and end-to-end live investigation execution through the web UI

## v1.2.2

- improved SPL Optimization AI Engine messaging so operators can understand what it does, why it helps, and what approving a suggestion actually changes
- cleaned local learning history handling by auto-staling older pending suggestions and stripping legacy truncated sourcetype references from learned proposals
- bounded SPL Optimization AI Engine runs to a smaller, faster working set and shortened per-model timeouts so the page no longer appears stuck at the same bundle for long periods
- hardened local learning run-state handling so interrupted runs surface as interrupted instead of appearing to remain in progress indefinitely
- rebuilt and refreshed the public `v1.2.1` screenshot set from the live `v1.2.1` container so the repo visuals match the actual running UI

## v1.2.3

- clarified SPL Optimization AI Engine operator messaging so the page explicitly reports whether the run used the fast deterministic mode or the guarded model-assisted path
- added clearer no-gain messaging when a learning run finds no environment-aware SPL-writing improvement beyond the current baseline
- added active learned-state, cache hit/miss, candidate filtering, and run-duration visibility so operators can tell what changed between runs
- hardened the Learning page client behavior by fixing the onboarding modal click interception on `/learning` and removing the JavaScript parse error that made `Run Optimization Cycle` appear dead
- added the current `v1.2.3` Learning page screenshot to the public README screenshot set

## v1.2.4

- redesigned the investigation drawer into a sticky Splunk-first analyst workbench with non-redundant `Pivot`, `Evidence`, `SPL`, `Case Flow`, `ATT&CK`, `Decision Trace`, and `JSON` views
- improved investigation trust cues with phase-state visibility, clearer long-running guidance, stronger evidence handoff, and row-level Splunk drill-down links that preserve the original search scope and time range
- expanded the SPL Optimization AI Engine into a real repository-backed workflow with reusable SPL assets, explicit approval flow, and a dedicated SPL Asset Repository surface
- reorganized the admin/control surfaces around current state, next action, and working context, including grouped Operator Audit history and workflow-first artifact views
- refreshed the public README screenshots and release notes so the GitHub view matches the current `v1.2.4` interface

## v1.3.1

- made environment grounding materially more authoritative by learning field inventory per `index + sourcetype`, rewriting generic SPL toward the discovered local domains, and blocking unsupported data families instead of inventing fake local mappings
- fixed several demo-breaking intent paths so successful logins, Apache web activity, Linux session activity, Office 365 management activity, and CloudTrail routing use learned local domains and pass the same runtime validation path the UI enforces
- replaced the old saved-step investigation memory with a durable PostgreSQL-backed case store, persistent case/node ids, structured pivot context, and a richer Investigation Timeline workflow for reopening original findings and deeper pivots without rerunning Splunk
- added a dedicated Case Workspace and a rebuilt Investigation Drawer timeline that behaves like an analyst reasoning surface instead of a chronological log
- fixed SPL asset repository approval and rejection so actions resolve correctly against persisted records
- hardened analyst-facing output so even when the final-summary model falls back, the UI still shows intent-aware, evidence-aware current assessments instead of a generic execution stub

## v1.3.5

- fixed `/api/ask` so optional post-run enrichment and case persistence can no longer turn a successful investigation into an HTTP 500 failure after the result already exists
- added surfaced multi-model summary diagnostics for fallback behavior: `summary_fallback_used`, `summary_error`, and `summary_quality_reason`
- clarified new-install guidance in the Initial Setup Guide and live Configuration page so operators build Data Domains and run real investigations before starting SPL Optimization
- retained green `Open In Splunk` handoff in the Investigation drawer and MCP chat client, and restored clickable evidence-row drilldown so analysts can open focused searches directly from sample rows
- removed the unintended fallback default UI credential path so fresh installs no longer invent or honor credentials before first-run setup completes
- restored clean first-run bootstrap behavior for deployment installs by allowing the server to stay up with no configured users and redirect `/login` to `/setup/first-run`
- fixed live MCP query execution after runtime configuration changes by resolving `SPLUNK_MCP_URL` at call time instead of caching a stale startup value while the Configuration probe uses the current saved value
- fixed Splunk handoff URL resolution so explicit `SPLUNK_WEB_URL` overrides are honored correctly instead of being dropped by the env-file parser path
- hardened `Open In Splunk` and clickable evidence-row drilldown across different A.G.E.N.T. Smith hosts by probing more than one candidate Splunk Web URL when no explicit override is configured
- added deterministic Splunk Web auto-detection that derives the host from Splunk MCP/base settings and probes `https://HOST:8000` first, then `http://HOST:8000`
- persisted auto-detected `SPLUNK_WEB_URL` during runtime configuration saves so Splunk handoff behavior stays stable after first successful detection
- surfaced Splunk Web handoff validation explicitly in Configuration so operators can see whether `Open In Splunk` will render before leaving the page
