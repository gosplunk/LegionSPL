# NF4 identity diagnosis v1

Authorization: Joe's 2026-10-28 bounded runtime-identity investigation. The
two-hour window starts21:09:10UTC, with diagnostic work ending by22:49:10UTC
and final closeout by23:09:10UTC. No subagents.

Existing STOP review: `WORKER_RESULT.md` permits a separately reviewed
cross-backend compatibility investigation and requires review before another
AMD model smoke. `run_smoke.py` and `capacity_smoke.py` are single-use and must
not be rerun. The frozen manifest requires reconstruction and strict matching
before dequantization/adapter merge. It does not forbid reconstruction for
diagnosis. This diagnostic is confined to that reconstruction/comparison; it
does not run the guarded smoke, load an adapter, dequantize/merge a model, perform
a forward/generation/backward pass, construct an optimizer or train.

Protected inputs: original failed report/logs, recipe, verification source,
frozen1763-tensor manifest, installed environment and accepted profile1.0.1
receipt remain unchanged. The original assertion hashes tensor dtype, shape
and exact contiguous bytes, after PEFT preparation but before adapter loading.
The first load captures both pre/post-preparation maps and retains every mismatch.
No changed tensor or metadata is accepted merely because it is reproducible.

Run only on an idle RX7600S/gfx1102, with no KFD compute client, three final
zero-busy samples and at least7GiB free VRAM. Existing desktop graphics clients
are recorded. Acquire the existing worker lock without truncating it. Recheck
source and accepted-evidence pins. Use the existing venv read-only in the
separate diagnostic worktree/directory; no package upgrade or model download.

At most two exclusive load reservations. Each process has an outer180second
wall bound and an85% PyTorch allocator cap, which only tightens this diagnostic
allocation. Sample native VRAM/GTT throughout; retain peak allocated/reserved,
native minimum free and final post-unload state. A load is never evidence of
training capacity. Do not repeat an OOM or raise budgets to force success.

The first load uses the original quantization settings unchanged. Only a
justified repair can use the remaining load reservation. If repair changes
quantization/runtime, one repaired load alone cannot establish two-load
reproducibility; report the remaining verification instead of fabricating it.
If the original contract matches without a construction change, a second
identical diagnostic can test reproducibility within the two-load allowance.

Original scientific Gate10 STOP, parent1121 and closed children remain binding.
No follow-on training or campaign is launched by this investigation.

## Closeout and arithmetic source

Both load reservations were used: native1671/1763 and offset-reconstruction
1760/1763. Candidate reference-state-v2 has CPU-only verification and must
not be loaded under the exhausted allowance. All original identity checks
remain binding; do not run the original single-use smoke. Full frozen identity
and reproducibility across new authorized load-only checks are the next gate,
not a training smoke. See the central handoff for retained numeric evidence.

CPU diagnostic `legacy_codes` mirrors the binary-search/code-midpoint rules
in bitsandbytes0.48.1 `csrc/kernels.cu`, `dQuantize`:
https://github.com/bitsandbytes-foundation/bitsandbytes/blob/0.48.1/csrc/kernels.cu
The reference functional reduction is at:
https://github.com/bitsandbytes-foundation/bitsandbytes/blob/0.48.1/bitsandbytes/functional.py
The CPU reconstruction is diagnostic and accepted only when an entire array
reproduces its original dtype/shape/byte hash. A global rounding adjustment
is not a qualified replacement. No model weights are downloaded or published.
