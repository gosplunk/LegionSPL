# Synthetic Splunk Laboratory V1

Implemented centrally at `/root/synthetic_splunk_lab_v1`. Start with [RESULT.md](RESULT.md), [TOPOLOGY.md](TOPOLOGY.md) and [HANDOFF.md](HANDOFF.md). The offline core and inline native calibration are tested. Live provisioning/ingestion remains blocked by verified topology and physical-retirement constraints; zero scenarios are benchmark admitted.

```sh
bin/legionlab --help
python3 -m unittest discover -s tests -v
bin/legionlab plan
bin/legionlab coverage
```

No runtime dependencies beyond Python 3.11+. Optional shared-contract validation uses jsonschema. All shipped Splunk/systemd configuration is review-only and has not been deployed. Documentation: ARCHITECTURE.md, GENERATOR.md, DATA_FAMILIES.md, SCENARIO_CONTRACT.md, LIFECYCLE.md, RETENTION.md, COVERAGE.md and deployment/README.md.

## Sourcetype expansion — 2026-10-23

The source factory now catalogs 368 distinct real sourcetypes across 19 catalog families (373 provider-specific profiles). It has 25 native READY real sourcetypes and 50 fictional profiles, including 40 generated custom-TA contracts and 10 no-TA contracts; 16 fictional profiles are native READY across all eight custom formats. The 41 latest READY profiles killed 82 mutations. These counts are separate from the original 114 indexed scenario admissions and 228 kills, which remain intact.

Installed on .122 without restarts: Defender Advanced Hunting TA 1.4.2 from a pinned official Splunk repository (community best-effort support), and the generated passive legionlab_custom_sources_v1 1.0.0. No indexer app/bundle or index configuration was changed. All three ARM peers remain healthy; four lab indexes retain 172800-second policies. Native physical expiration is still pending observation.

Current genuine failures: four collection-time cloud inventory profiles fail event timestamp requirements. Apache/Nginx TA retrieval requires Splunkbase authentication/terms. Full Slack/Jira packages remain blocked for collection/code/configuration risks. Complete CIM model certification and untested catalog entries are not claimed. Native JSON arrays, booleans, aliases, calculated fields, regex extractions, lookup results and custom authentication tags were checked in representative fixtures.

See [the expansion handoff](SOURCETYPE_EXPANSION_HANDOFF.md), [native results](NATIVE_EXTRACTION_RESULTS.md), [installation report](TA_INSTALLATION_REPORT.md), and [registry](SOURCETYPE_REGISTRY.md). Source commands: `bin/legionlab sourcetypes --help`, `bin/legionlab ta --help`, and `bin/legionlab generate --mode fictional --count 50`. `LEGIONSPL_MODEL_LAB_SIDECAR` is deferred; model bakeoffs were not implemented or run, and legacy candidate CLI execution now returns an explicit boundary error.


## Coherent customer environments

The source-fidelity milestone adds versioned entity/activity simulation, native vendor-format semantic qualification, collection-time contracts and cross-source admission. Start with [ENVIRONMENT_COMPOSITION.md](ENVIRONMENT_COMPOSITION.md), [MULTISOURCE_SCENARIOS.md](MULTISOURCE_SCENARIOS.md), and [SOURCE_FIDELITY_REPORT.md](SOURCE_FIDELITY_REPORT.md). Use `bin/legionlab environments --help`, `bin/legionlab raw-semantics --help` and `bin/legionlab snapshots --help`. Model inference and bakeoffs remain outside this project.

## Consumer-ready environment factory

The distribution is version 1.1.0; the original generator protocol remains 1.0.0 for exact historical reproduction. The current environment generator is `environment-factory/2.2`, with public interface `legionlab.consumer/1`.

Use `bin/legionlab factory --help` for generation, coverage selection, paginated catalogs, schema/receipt exports, native fixture preparation, verification and regeneration. `from legionlab.consumer import Client` provides the public local client without private-state access. Final readiness and exact commands are in [FINAL_HANDOFF.md](FINAL_HANDOFF.md) and [CONSUMER_API.md](CONSUMER_API.md).
