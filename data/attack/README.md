# Offline MITRE ATT&CK catalog

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. The complete upstream license and disclaimer are retained in [LICENSE.MITRE.txt](LICENSE.MITRE.txt).

This normalized **Enterprise ATT&CK 20.0** snapshot contains 706 active technique/subtechnique definitions and 15 tactics. It retains names, authoritative citations, tactic relationships and subtechnique parents. Revoked/deprecated objects are excluded. Definitions describe the knowledge base; their presence never proves that a technique occurred in an investigation.

The source collection itself identifies release 20.0. On 2026-10-23 the explicit preparation downloaded the following pinned official files, outside runtime inference:

- [Official STIX collection](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/c2494b29dd268c46a5d0ea0990553e4327cd2253/enterprise-attack/enterprise-attack-20.0.json), 55,271,014 bytes, SHA-256 `81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352`.
- [Official license](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/c2494b29dd268c46a5d0ea0990553e4327cd2253/LICENSE.txt), SHA-256 `738144f7fb054722a4ef9d3367c51710341dc12fc574c6ac3a41daaaecd8bf5e`.
- Normalized content hash: `e3dceb30f28f935a49827082a0a87195a15ee7271fd7dc410a0edfc526431258` (canonical JSON excluding the hash field itself).

The full source STIX bundle is not duplicated in this repository. The normalized snapshot is about 200 KB. Its source identity and content hash are embedded in the file; runtime additionally verifies the accompanying license bytes. These are integrity/provenance records, not digital signatures or evidence of detection accuracy.

## Explicit operator update

Obtain a versioned collection and its license from a pinned commit of the official repository. Verify their origin and record the downloaded collection's SHA-256. Then run the local-only importer with explicit paths:

```bash
PYTHONPATH=.:scripts python -m scripts.attack_catalog import \
  --stix-file /path/to/enterprise-attack-20.0.json \
  --release 20.0 \
  --source-url https://raw.githubusercontent.com/mitre-attack/attack-stix-data/c2494b29dd268c46a5d0ea0990553e4327cd2253/enterprise-attack/enterprise-attack-20.0.json \
  --expected-sha256 81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352 \
  --license-file /path/to/LICENSE.txt \
  --output /chosen/directory/enterprise-attack.json
```

The importer verifies collection/release identity, source hash, definitions and relationship references before writing the normalized snapshot and adjacent license. It never fetches URLs, changes saved roles, or contacts an inference runner. Runtime defaults to the bundled snapshot; an operator can select another local snapshot with `AGTSMITH_ATTACK_CATALOG_PATH`.

Mapping proposals must reference active catalog IDs and actual `evidence_packet.facts[].id` values. Query/record IDs alone cannot ground a proposal. Accepted proposals remain explicitly unvalidated hypotheses, with canonical catalog names/citations; a model cannot turn agreement or topic similarity into an observed finding.

[MITRE data model and usage](https://github.com/mitre-attack/attack-stix-data/blob/c2494b29dd268c46a5d0ea0990553e4327cd2253/USAGE.md), [official collection index](https://github.com/mitre-attack/attack-stix-data/blob/c2494b29dd268c46a5d0ea0990553e4327cd2253/index.md).
