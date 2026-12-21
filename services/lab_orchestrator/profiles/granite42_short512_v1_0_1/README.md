# Granite curriculum data profile v1.0.1

`legion-granite42-short512-v1.0.1` admits only the 118 existing training records in
`granite42-3b-mixed-skills-short512` from `curriculum-0.3.2-20261026`.
It does not qualify a model runtime or enable training.

The controller rechecks the pinned `.49` release, validation inputs/policy,
catalog, models and exact export on every compatibility job. Its selected
admission projection must reproduce `admission.json` byte for byte. This is
evidence of existing decisions; canonical curriculum authority remains on `.49`.
Development answers are not transferred in the projection.

`loader.py` requires the pinned export, admission projection and installed
tokenizer/template. It preserves the five source fields, derives `split` and
data-only `training_admitted`, and adds unshifted completion labels. The prompt,
assistant header and empty thinking prefix are ignored with `-100`. Genuine EOS
and the official trailing newline remain supervised. The CPU collator right
pads by actual length, masking only added positions even though pad ID is EOS.
The full example remains bounded by its manifest length and 512-token cap.

`validate.py` exercises all 118 records through the installed loader and torch
CPU tensor collator, including mixed lengths and in-memory malformed/split/
admission/masking controls. It does not load weights, perform inference, create
an optimizer, initialize a GPU or start training. Receipts keep data compatibility
separate from the retained `AMD_WORKER_SOFTWARE_INCOMPATIBLE` NF4 STOP.

The existing `curriculum_compatibility` Lab Control operation installs these
versioned files immutably under the native worker's
`curriculum_profiles/granite42-short512-v1.0.1/`, then publishes its receipt through
the existing fenced Model Lab ledger. Source and evidence hashes bind each job.
Neither the final-JSON recipe nor historical smoke checks are edited or reused
as a curriculum runner. Other exports retain their previous diagnostic path.

Rollback selects the previous lab-worker image; retain this directory and its
immutable receipts as evidence. No frozen export, historical verdict, model
manifest or scientific campaign state needs restoration or rewriting.

Patch1.0.1 caches the installed vocabulary size once. The unqualified v1
execution hit its unchanged timeout; its source and worker directory remain
retained. This patch changes no admission, sequence, answer or loss-mask rule.
