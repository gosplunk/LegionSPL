# Synthetic Laboratory final readiness

Observed 2026-10-23T23:52:04.430411+00:00. Current factory **environment-factory/2.2**: **56 distinct coherent environments**, **178 admitted cross-source scenarios**, **144 tested source combinations**, **104 three-or-more-source scenarios**, **356 killed cross-source mutations**. A combination means exact sourcetypes consumed by an admitted correlation, not every source merely present in its environment. Time realizations and old factory versions do not inflate these counts.

Offline scale: 1000 deterministic current-version definitions and 13400 scenario definitions, with zero events indexed by that scale test. Original 114 admissions / 228 kills, 50 real-source verifications, 30 standalone fictional verifications, all sixteen original operations, old failures and the precision rejection remain preserved. These are separate categories.

Core completion gates PASS; independent evidence: evidence/finalization/final-validation.json. Baseline 142 tests passed before modification; final regression **177 tests PASS**. The read-only shared-contract dependency and pending natural expiration are explicit permitted exceptions, not fabricated successes.

All three special ARM 9.3.2 peers remain healthy; every lab index has verified repFactor=auto, retention=172800, maxHotBuckets=3, maxHotSpanSecs=21600, maxHotIdleSecs=3600, size cap=1024 MB per index/peer and no archive/remote path. Total observed physical lab footprint is 4947968 bytes, including replicas and prior data. No Splunk restart, index removal, vendor TA change or model execution occurred.

See CONSUMER_API.md, SCALE_VALIDATION.md, COVERAGE_GAPS.md and FINAL_HANDOFF.md.
