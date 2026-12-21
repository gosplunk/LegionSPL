# Source-selection evaluation — 2026-10-27

> Lab record. Host names, model choices, paths, results and procedures below refer to the original lab. Some require private fixtures or workers. For a new installation, follow the [current setup guide](../runbooks/initial_setup.md).

The canonical handoff owns deployment status. The architecture and frozen acceptance criteria explain the implementation. This report distinguishes offline graph execution, authenticated product verification against native Splunk, and the external qualified laboratory.

## Frozen baseline and independent truth

Baseline code is `37734df9c4cf37c5ca147e67f5215945b83631f5`, before this task. Development and renamed held-out environment definitions were frozen before behavior changes. The fixture author specifies allowed sources, relevant sources, event IDs, fixed times, output units and expected partial/ambiguous outcomes. Expected answers are not computed by the selector. Both versions run the same independent bounded SPL oracle and fixed model proposals through the actual investigation graph. The adapter supplies declared visibility; fresh native inventory transport has separate tests and live verification. Each case has an isolated cache/checkpoint directory. The runner's reserved inventory slot makes the five-search comparison conservative even when supplied visibility avoids a transport call.

Runner, development definitions, renamed held-out environments, final held-out compositions, and exposure ledger are versioned. Reports contain source selection and result agreement, not private model reasoning or credentials.

## Executed comparison

“Outcome agreement” includes explicitly expected unresolved, ambiguous and partial answers; it does not mean every case produced a complete answer. Recall is selected relevant sources / independently declared relevant sources. An honest unresolved source still reduces recall. Unsupported selections and unnecessary answer searches were zero in every row. Final audit version 3 additionally requires partial completion flags when a relevant source was omitted despite successful records. Earlier version 2 disclosure-only reports remain archived; they overstate baseline completion honesty in one development and one renamed case.

| Cohort | Version | Outcome agreement | Relevant sources | Coverage honesty | Search calls | Model calls | Offline median / p95 seconds |
|---|---|---:|---:|---:|---:|---:|---:|
| Development (15) | Baseline | 3/15 | 3/22 | 14/15 | 45 | 24 | 1.802 / 4.392 |
| Development (15) | Final f8552b8 | 15/15 | 21/22 | 15/15 | 58 | 33 | 1.301 / 1.785 |
| Renamed held-out v1 (15) | Baseline | 3/15 | 3/22 | 14/15 | 45 | 24 | 1.913 / 3.902 |
| Renamed held-out v1 (15) | Final f8552b8 | 15/15 | 21/22 | 15/15 | 58 | 33 | 1.251 / 1.722 |
| Composed held-out v4 (12) | Baseline | 1/12 | 1/22 | 12/12 | 34 | 14 | 1.647 / 4.694 |
| Composed held-out v4 (12) | Final f8552b8 | 12/12 | 20/22 | 12/12 | 51 | 24 | 1.669 / 2.499 |

Machine-readable executed reports retain every case. Offline latency is Python graph/oracle time with fixed provider responses, **not live model or Splunk latency**. Revised calls increased because discovery now evaluates complementary sources instead of stopping early; the configured per-request search budget remains five. The held-out v4 omissions are an empty unresolved source and a source for an ambiguous unique-activity request. Neither is represented as zero activity.

Renamed held-out v1 uses the same format families as development and therefore provides limited independence. Additional composition cohorts were frozen and executed in sequence. Versions 1 (9/11 first agreement), 2 (12/13), and 3 (8/10) were inspected for repairs and the **entire cohorts are development-exposed**. Repairs included partial-evidence validation, textual DNS query type recognition, nested `event.action`, and independent-oracle handling of XML/JSON and counts. Those repaired runs are not held-out qualifications. Fresh v4 was frozen with SHA-256 `a66cb25485847219efd83d3beab18f8fd165be5b952848a8aa9d504414cb3748`; its first execution passed without case-driven repair. This finite suite does not demonstrate universal schema comprehension.

## Generalization and failure boundaries

Executed graph/unit cases cover Windows-only and identity-provider-only authentication, Linux absent, mixed native/custom authentication, renamed and misleading source names, reordered inventories, complementary additions, large inventories with relevant late cards, metadata denial, empty observations, stale receipts, identity/environment separation, partial data-model evidence, source failures, attribution and duplicate records. Explicit Linux/dataset/entity restrictions remain constraints. Unsupported unique-activity and correlation semantics remain unresolved instead of becoming event counts.

Non-authentication cases include process activity, network connections, DNS, HTTP/application failures, cloud control-plane write observations, configuration/privilege activity, timelines and unfamiliar structured activity labels. Native-format evidence and field agreement are tested separately from name hints. Request deadlines/cancellation, replay/reopen, bounded branches, field-role isolation and saved-case projection have regression coverage. A failing source retains the successful branch's rows while full-answer support remains false.

## Authenticated product evidence

Restricted raw receipts and screenshots are retained in `artifacts/source-selection-20261027/`. Initial isolated browser runs use the actual configured provider roles and native Splunk connection, normal form login, a temporary analyst, and private isolated application state. They are real product requests against native data, but are **not production deployment verification**:

| Request | Question family | Observed result | Elapsed |
|---|---|---|---:|
| `req_b3a6afd8` | Broad failed authentication | Windows Security and Linux audit; zero matching records, independently checked at 1793069453..1793073053 | 40.61 s |
| `req_d44b019b` | Explicit Linux failed authentication | Linux audit only; zero independently checked at 1793068534..1793072134 | 61.79 s |
| `req_0389e7db` | DNS queries | 42 Sysmon DNS records, independently checked at 1793067185..1793070785 | 72.67 s |
| `req_bacb45a5` | Process activity | 100 bounded records; independent source count 532 at 1793067306..1793070906 | 79.96 s |

The broad final request used no compatible saved semantic receipt. Reopen and explicit replay, including across an image restart, added zero model/search operations. These windows are fixed original wire bounds, not later “last hour” queries.

The authenticated partial-failure request `req_015463dc` uses an **isolated inert MCP fixture**, the real provider and product UI: two complementary network sources, two retained records from the successful branch, one failed branch, five search calls, 19.79 seconds, no browser page errors. Its scope reports incomplete results and exact per-branch searches. Reopen and replay added zero operations. This is neither native Splunk execution nor qualified-lab admission.

The canonical handoff records the four authenticated production journeys on `91352df`, their fixed-window native checks, the final deployment-delta request, and cleanup. The live broad request selected Windows Security plus Linux audit; explicit Linux stayed Linux-only. DNS returned nine native records; process creation returned a 100-record preview of 531 independently counted records. These production results remain explicitly partial because source discovery is bounded. The native internal-inventory check on final `f8552b8` observed eight authorized internal indexes using the existing permitted-policy path and one metadata search; this is backend inventory verification, not a platform-health answer qualification.

## Qualified-lab availability

The current Synthetic Data handoff confirms historical 56 qualified environments and 178 admitted cross-source scenarios; 1,000 definitions and 13,400 scenario definitions were not native admissions. The original consumer is the OS-authorized CLI at `.135:/root/synthetic_splunk_lab_v1`. Its local copied `FINAL_HANDOFF.md`, schema/receipt/export interface and independently qualified scenario definitions were inspected. The available `.122` inventory did not establish a current realization of the requested qualified environment.

Authorized SSH to `.135` was rejected. The deployed local query gateway is MOCK, there are zero local native admissions, and `.247` cannot reach the existing HEC listener. No synthetic events were injected into production, no token/role/firewall/retention changes were made, and no native qualified multi-source execution is claimed. Once authorized source-host access is restored, the exact next read-only step is:

```bash
cd /root/synthetic_splunk_lab_v1
bin/legionlab factory inspect --environment factory2_ec15742b6c7b10bdd4cdf6e2
bin/legionlab factory fixture --environment factory2_ec15742b6c7b10bdd4cdf6e2 --verify
bin/legionlab factory receipts --environment factory2_ec15742b6c7b10bdd4cdf6e2
```

If expired, use the established bounded DEVELOPMENT-only `factory regenerate --environment factory2_ec15742b6c7b10bdd4cdf6e2 --dry-run`, review its approved lab destination, then regenerate through that authorized source-host mechanism. This task did not execute regeneration or bypass the blocked HEC path.
