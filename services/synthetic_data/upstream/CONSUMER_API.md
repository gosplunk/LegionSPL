# Consumer API v1

Interface: legionlab.consumer/1. JSON stdout; errors/exit status on stderr. Stable public Python client: `from legionlab.consumer import Client`; instantiate with the provider's bin/legionlab path. It invokes the public CLI without reading private state or importing generator modules. No shell evaluation is used.

Definitions are immutable and independent of time. A realization binds one definition to an explicit recent anchor; relative ordering and durations are preserved. Scenario identities remain definition-derived. Source fixtures, qualification results and receipts are immutable. Regeneration creates a new realization/run/source namespace; it never edits an old receipt.

Metadata includes generator version/parameters, definition hash, source vendors/formats/providers/attribution, objective complexity, dependency descriptions and typed required outputs. Requested generation presets are separate from effective complexity, which is classified by actual source count, dependency depth and network segments. Schema responses declare physical fields/mappings and timestamp semantics. Receipt summaries expose immutable receipt hashes and pass/kill statuses, not oracle answers, SPL references, native answers or raw witness events.

Fixture states are UNPREPARED, ELIGIBLE, EXPIRED, MISSING_OR_CHANGED, CALIBRATION_CHANGED and BACKEND_CHANGED. ELIGIBLE alone is a time-policy assessment; require fixture --verify for fresh searchability. Preparation checks source counts and current configuration/backend identity before reuse. On regeneration it repeats exact raw/extraction checks, independent oracle/reference agreement and two native mutation kills. The public regeneration rehearsal created a fresh native realization with unchanged definition and oracle hashes while preserving the prior receipt; natural expiration was not fabricated. Returned search_scope contains the exact lab index, owned source selector and knowledge context for an authorized external search consumer. Credentials are never exported. Retention eligibility is distinct from an exact deletion date.

Prepare/regenerate are explicit ingestion operations and support --dry-run. Catalog/filter/export/receipt/schema queries are read-only. Pagination uses --limit 1..500 and --offset. Filters include sourcetype, vendor, format, effective complexity and qualified-only. The training audience is a restrictive output policy under the invoking OS account; it does not grant access. Private classes fail closed even when a caller knows an identity. Private answers are never exported.

Preparing historical factory 2.0/2.1 definitions is blocked: those native semantic receipts predate the stricter graph gate. Their bytes and original PASS results remain preserved as historical calibration evidence. Create a 2.2 definition rather than rewriting an old definition.

The wheel contains executable source, including the public client. The provider workspace supplies its separately protected configuration/registry/state. A copied wheel alone is not a deployed Splunk environment service.

```bash
cd /root/synthetic_splunk_lab_v1
# Define a new environment without indexing it.
bin/legionlab factory generate --seed 810000 --sources 6 --complexity MODERATE --generator-version environment-factory/2.2
# Use the returned environment_id; this existing qualified ID also works:
ENV=factory2_ec15742b6c7b10bdd4cdf6e2
bin/legionlab factory inspect --environment "$ENV"
bin/legionlab factory schemas --environment "$ENV"
bin/legionlab factory scenarios --environment "$ENV"
bin/legionlab factory prepare --environment "$ENV" --dry-run
bin/legionlab factory prepare --environment "$ENV"
bin/legionlab factory fixture --environment "$ENV" --verify
bin/legionlab factory receipts --environment "$ENV"
bin/legionlab factory export --environment "$ENV" > consumer-manifest.json
# Deterministically regenerate an expired fixture at a new explicit recent anchor.
bin/legionlab factory regenerate --environment "$ENV" --dry-run
bin/legionlab factory regenerate --environment "$ENV"
bin/legionlab factory list --qualified-only --limit 25
bin/legionlab factory list --vendor Microsoft --format JSON --limit 25
bin/legionlab factory select --population 1000 --count 50 --seed 720000
bin/legionlab factory coverage
bin/legionlab factory contract-status
bin/legionlab retention-audit
bin/legionlab factory recover
bin/legionlab factory recover --execute
bin/legionlab cleanup --expired --dry-run
bin/legionlab cleanup --expired --execute
python3 -m unittest discover -s tests -v
```
