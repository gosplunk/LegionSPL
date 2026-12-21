# Synthetic Splunk Laboratory V1

The central application runs independently of SPLJudge at `/root/synthetic_splunk_lab_v1` on rpi3, 192.0.2.135. Python 3.11+ and the standard library implement the control plane. The earlier offline milestone is preserved in `evidence/history/offline-milestone-v1-20261022.tar.gz`.

| Responsibility | Modules |
|---|---|
| Typed versioned envelope and validation | models, contracts, schemas/ |
| Nineteen synthetic analogue families, four layouts, profiles | families |
| Sixteen semantic operations and reference/mutation compiler | operations, compiler |
| Seeded canonical fixtures and explicit recent realizations | generator, canonical |
| Independent exact Python semantics | oracle |
| Bounded verified-TLS HEC with acknowledgements | transport, tls |
| Owned native search jobs on .122 | native |
| Indexed extraction/reference/mutation admission | admission |
| Persistent registry, reservations, quotas, leases and receipts | ledger |
| Effective policy, cluster resources and physical footprint | observer |
| Owned local/search cleanup, separate retention reporting | lifecycle |
| Campaigns and prepared-reference candidate evaluation | campaign |
| Immutable reference cache and private pool export | qualification |
| Machine-readable CLI and coverage | cli, reporting |

The live pipeline compiles a deterministic fixture, validates types/timestamps, checks approved persistent storage and current cluster health, ingests through HEC, checks exact indexed count and metadata/storage peer, checks typed extraction, recomputes the independent oracle, executes native reference SPL, executes each wrong mutation, and admits only exact agreement with all meaningful mutations killed. Immutable references and append-only receipts record what actually ran. Inline calibration remains separate from indexed admission.

Four persistent manager-distributed indexes separate train, development/disposable, promotion and confirmation pools. Splunk native retention expires indexed data; run completion and local cleanup are independent. Physical expiration remains pending until observed over time. No physical-deletion proof or index retirement is required for admission.

HEC uses a separate trusted IP-SAN certificate. Existing management TLS is verified with its SSH-bootstrapped CA, explicit certificate name, and exact leaf pin. Search jobs run under a dedicated account with only the search capability and access to the four laboratory indexes. The controller retains private administrator access for read-only policy/health discovery and reviewed deployment operations.

Default limits: 10,000 events and 16 MiB per run, aggregate 100 events/s, 50-event/128 KiB batches, at most two native workers, 30-second search runtime, one active campaign, four indexes, 6 GiB observed replicated footprint, at least 10 GiB free and less than 80% disk use per peer, at least 1 GiB available memory and load below 1.5 per CPU. The index size cap is 1 GiB/index/peer; four indexes across three peers have a 12 GiB configured aggregate cap. The earlier 6 GiB ingestion gate leaves headroom. Directory accounting already includes copies and is never multiplied by RF again.

A prepared-reference candidate evaluation checks identity/eligibility and fixture count, then executes the candidate pipeline without rerunning the accepted reference or mutations. Its read-only command allowlist excludes new base searches, subsearches, macros and writing commands. Untrusted external consumers still require process/account isolation; local root access can read private pools.

Remaining scope includes raw/mixed text ingestion beyond the existing JSON layouts, general nonterminating decimal precision semantics, SPLJudge-owned shared-schema mapping when available, broader concurrency/resource calibration, and observation of the full native expiration cycle. See RESULT.md for measured rather than projected outcomes.

## Source factory extension — 2026-10-23

The preserved scenario engine is extended by separate registry, raw renderer, custom TA generator, pinned package inspector, deployment manager, raw transport, native extraction qualifier and coverage modules under legionlab/sources. Raw HEC deliberately omits indexed fields and time overrides. App-scoped native jobs verify automatic knowledge without manual parsing. Immutable source receipts and fixture manifests live under state/sources; they do not overwrite the original scenario/cache identities. The independent source oracle computes ordered grouped counts, while the original engine retains its broader 16 operations. Complete CIM model certification remains separate from declared normalization-field checks. Model evaluation belongs to the deferred LEGIONSPL_MODEL_LAB_SIDECAR.

## Environment factory and consumer boundary

`legionlab/factory/` adds immutable definitions, recent indexed realizations, graph integrity checks, typed multi-stage semantics, coverage selection, configuration calibration, retention observations and a consumer facade. The legacy composition and original generator versions remain reproducible. Source-specific rendering and TA extraction remain independent from the Python semantic oracle. Native qualification uses exact raw fixtures and declared native fields; it does not parse fields manually in reference queries.

`legionlab/consumer.py` is the stable public client. It talks only to the versioned CLI. Consumer DTOs are allowlisted; private use classes fail closed and receipt exports omit answers. The provider workspace holds protected credentials and private evidence. This is a local OS-authorized service interface, without an HTTP listener or model runner.
