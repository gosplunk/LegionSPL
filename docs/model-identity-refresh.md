# Offline model discovery and identity maintenance

> Scope: recorded inventory, hardware and measurements reflect the documented lab run. Check the saved assignments and installed inventory on your own provider before using these results.

## Reusable logo catalog — 2026-10-22

For curated family/publisher/parent identity maintenance and portable offline export, use [the catalog guide](model-logo-catalog.md). `model_logo_catalog.py validate`, `gallery` and `export` never contact endpoints, alter assignments, import selectable models or refresh the top-100 snapshot. The existing network-enabled top-100 refresh remains separate and explicit. Reviewed source evidence is in `assets/legion/models/family-evidence-20261022.json` and `docs/new-model-logo-source-review-20261022.json`; source and weight licensing are distinct from artwork permission.

## Installed-first artwork maintenance — 2026-10-21

The installed-model review adds eight reviewed local assets and 28 exact aliases, bringing the curated catalog to **87 aliases, 23 recognized families plus unknown, and six anchored rules**. No top-100 refresh was run; the original 100-record snapshot and its retrieval timestamp remain byte-identical. [Before/after inventory evidence](model-artwork-coverage-20261021.json) records 58 installed IDs, seven saved assigned artifacts and 12 logical roles separately from catalog-only records.

Current installed coverage is **25 family / 15 publisher / 18 intentional fallback** (previously 7 / 3 / 48). All seven assigned artifacts have artwork. Exact aliases `ornith35b:latest` and `qwen3827b:latest` have recorded identical-endpoint-digest evidence; no suffix stripping or substring family inference was introduced. Endpoint-native IDs and connection IDs remain unchanged. Publisher, artifact publisher and converter are distinct fields; inherited Regex remains a separate logical role with the Writer's connection/model.

For future updates, verify exact artifact lineage and graphical-use terms first, bundle/pass the existing strict validator, and add manifest source/hash/surface/attribution data before changing aliases. A code/weight license or hosted organization avatar alone is insufficient. [Artwork sources and remaining gaps](inference-identity-assets.md) document each new asset and the ten unresolved installed families. Use the existing explicit `visual_identity_assets.py --dry-run` / `--write` commands; no background network access or scheduled refresh is added. Runtime identity surfaces share the same metadata and local renderer, including selected assignment previews; native dropdown choices remain exact text IDs for keyboard/platform accessibility.

The older inventory counts below describe the initial identity release and are superseded by this audit for installed-model coverage.


Model identities are presentation metadata. They do not change inference routing,
assignments, exact endpoint identifiers, model installation, or runtime loading.
Curated recommendations remain in their existing configuration layer. The
Hugging Face discovery snapshot is deliberately separate from endpoint inventory
and from the role selectors.

## Reproducible top-100 snapshot

The bundled snapshot is `assets/legion/models/huggingface-top100.json`. It was
retrieved on **2026-10-21 at 16:18:37 UTC**, using an unauthenticated request to:

```
https://huggingface.co/api/models?sort=downloads&direction=-1&limit=100&full=true&cardData=true&config=true
```

The first 100 public repositories returned by this request are retained in API
order, including ties. No task, chat, author, gating, architecture, or license
filter is applied. Every returned record was explicitly `private: false`.
Embedding, ranking, vision, speech, image, and other tasks remain in the snapshot.
The `downloads` value is copied from the response; its time window is **not
inferred**. The exact query, retrieval timestamp, response hash, rank, repository
ID, publisher namespace, config model type, task, card license fields, and declared
base models are recorded. The license fields describe model metadata; they do
not grant artwork reuse rights.

API behavior and model-card fields were checked against the official
[Hub API documentation](https://github.com/huggingface/hub-docs/blob/main/docs/hub/api.md),
[Hub model search documentation](https://github.com/huggingface/huggingface_hub/blob/main/docs/source/en/guides/search.md),
and [repository card reference](https://huggingface.co/docs/huggingface_hub/en/package_reference/cards).

## Explicit refresh

From the repository root:

```sh
# Fetch a new public listing, audit all bundled artwork, and review changes.
.venv/bin/python scripts/refresh_model_identities.py --refresh --dry-run \
  --report output/model-identities/review.json

# Apply that exact cached response after reviewing the report; no network call.
.venv/bin/python scripts/refresh_model_identities.py --offline \
  --report output/model-identities/applied.json

# Recheck without modifying the snapshot or manifest.
.venv/bin/python scripts/refresh_model_identities.py --offline --dry-run
```

There is no scheduled job, startup refresh, browser-side fetch, or automatic
background network access. The ignored `output/model-identities/cache/` directory
contains the raw API response with its original retrieval time and hash. Without
`--refresh`, an existing matching cache is reused without contacting upstream.
`--offline` fails clearly if no matching cached response exists. Reapplying the
same cached response is idempotent. A new online refresh is intentionally capable
of changing the rankings and timestamp.

The command makes one public metadata request, with a 35-second request timeout,
8 MB response bound, and at most two retries for transient transport failures or
HTTP 429/5xx. Retry-After is respected up to a bounded 30-second wait. Permanent
errors such as authentication failures are not retried. No model files or weights
are requested. Failed listing or artwork validation preserves the bundled
snapshot. The JSON report lists additions, removals, changed records, identity
counts, and local manifest validation/hash changes. Reports and response caches
are ignored development artifacts, rather than production configuration.

## Resolution and asset review

`model_library_metadata()` first uses the existing curated exact aliases and
anchored namespace rules. Exact imported repository IDs can supply additional
publisher/task/lineage metadata only when no curated family matched. It never
renames the native ID. Unknown names do not borrow a publisher based on a loose
substring. A declared model-card `base_model` may establish lineage, while the
repository publisher and converter remain separate from the upstream family.
A conversion or fine-tune does not imply upstream endorsement. An unrecognized
ID is not evidence that an artifact is custom: the Custom badge requires an
explicit curated custom flag or provenance. Likewise, a local alias such as
`ornith35b:latest` is not assumed to identify a particular upstream repository.

The resolver uses official family artwork where already approved; Cisco
Foundation AI's artwork is correctly identified as publisher-level. The four
exact `sentence-transformers` namespace records use the reviewed official
Sentence Transformers project/publisher logo, not a purported MiniLM or Microsoft
model-family logo. The snapshot currently resolves four records to official
family logos, four to this publisher logo, and 92 to intentional neutral fallbacks. Meta Llama
retains an original neutral icon where reusable trademark terms have not been
established. New upstream repositories with unverified logo reuse terms use the
same locally bundled, original neutral model icon. Each record explicitly states
its fallback reason. A permissive model-weight license does not license a logo.

`assets/legion/identities/manifest.json` is the reviewed asset authority, including
source URLs, retrieval dates, classification, usage/license notes, local paths,
and SHA-256 hashes. The refresh command audits this manifest's existing assets
and can update hashes; it never downloads unreviewed artwork. Adding an official
asset requires checking its separate usage terms, sanitizing it through
`scripts/visual_identity_assets.py`, adding its provenance, and reviewing the
result before changing any identity mapping. SVG scripts, external references,
active content, and unbounded dimensions are rejected.

Every imported record starts `catalog_only: true`, `installation_state:
not_checked`, `compatibility_state: not_qualified`, and
`recommendation_eligible: false`. Discovery metadata alone never makes a model
selectable on an endpoint or recommended for an investigation. A catalog entry
can describe the same exact repository as a discovered endpoint model; those are
separate facts. Connection ID plus exact native model ID remains the assignment
identity.

The offline `imported_model_catalog(query, task, page, page_size)` API provides
search, task filters, and at most 48 records per page. Returned records are copies,
so callers cannot modify the cached snapshot. This API performs no network calls.

## Verification

```sh
PYTHONPATH=.:scripts .venv/bin/python -m pytest -q \
  scripts/tests/test_model_identity_catalog.py \
  scripts/tests/test_model_library_metadata.py
.venv/bin/python scripts/refresh_model_identities.py --offline --dry-run
```

Coverage checks public/ranked/100-record completeness, non-chat tasks, all local
icons, exact aliases and collision resistance, explicit lineage, safe fallbacks,
pagination, mutation isolation, cached idempotence, dry-run behavior, permanent
HTTP errors, and bounded rate-limit retries. Browser and hardware/provider asset
evidence is recorded in the consolidated visual-identity handoff.


## Observed existing-library coverage

The read-only endpoint inventory at **2026-10-21 16:19:54 UTC** returned 58 exact
installed/discovered IDs; 57 IDs were already in the saved library, and seven
unique models served the 12 effective roles (including inherited Regex). This is
listing and assignment evidence, not a generation or residency test. Hardware telemetry was unavailable. A separate read-only Ollama `/api/ps` report returned zero loaded models at that check; an empty hardware telemetry list alone would not establish residency.

[Per-ID coverage](inference-identity-catalog-coverage.json) records all 58 IDs,
saved/discovered/assigned distinctions, publisher/converter facts, provenance,
local artwork hashes, and explicit fallback reasons. All 58 resolve to valid
local artwork: seven family identities, three publisher identities, and 48
intentional neutral fallbacks. Exact quantization suffixes and local aliases
remain unchanged.

The starting curated catalog had seven family entries, 34 exact aliases, and six
anchored rules. A primary-source review added 25 exact native aliases, bringing
the alias count to 59 while preserving the family entries and rules. This includes
[Foundation-Sec 1.1's publisher model card](https://huggingface.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF),
the official Ollama [Ministral 14B](https://ollama.com/library/ministral-3:14b-instruct-2512-q4_K_M)
and [8B](https://ollama.com/library/ministral-3:8b-instruct-2512-q4_K_M) tags,
[OpenAI's gpt-oss repository](https://github.com/openai/gpt-oss), and exact HF GGUF
repository cards. An API-published namespace is recorded as the artifact's
publisher; declared base models identify converters separately. Names alone do
not establish lineage. Unknown or license-uncertain artwork remains a neutral
fallback even when the repository's textual metadata is known.
