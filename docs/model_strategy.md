# Model strategy

A role describes a job. The assigned tag identifies a model on a particular provider. The workflow decides whether to call it. For a supported compiled search, changing the writer may have no effect at all.

## Writer and repair profiles

| Profile | Built-in writer and repair tag |
| --- | --- |
| Quality | `hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M` |
| Balanced | Same tag as Quality in 2.0.0 |
| Constrained | `hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q4_K_M` |
| Custom | Inspect the saved assignments on the selected provider |

These values come from [runtime_config.py](https://github.com/gosplunk/LegionSPL/blob/v2.0.0/scripts/runtime_config.py). Changing between Quality and Balanced alone is not a comparison of different writers. A profile does not download weights or guarantee a model will fit.

## Other responsibilities

The built-in planner and analyst reviewer use Ministral 3B Reasoning. The fallback planner uses `ministral-3:3b`. Both peer slots use `gemma3:4b`. Security review, evidence review, continuation review and final summary default to Foundation-Sec 8B Reasoning. The [Regex specialist](regex-sme.md) can inherit the writer or use a dedicated assignment.

Ask Model has a separate assignment. A successful general chat only confirms that path. See the [role reference](models-role-reference.md) for when each reviewer participates.

## Choose an assignment

1. In **Settings → Configuration → Connections**, verify the model provider and its inventory.
2. Under **Models**, select an installed tag and save. Confirm the displayed assignment after reloading.
3. Use a question with known answers. Record the executed SPL and whether the writer actually generated it.
4. Change one assignment at a time. Compare the first candidate, final rows, elapsed time and memory use on the same input. Measure cold loads separately from warm calls.

For example, if a count is correct but a percentage always returns 100%, inspect the denominator in the generated SPL. If the SPL and rows are correct but the narrative mixes up the groups, examine evidence review and summary instead.

## Hardware and historical results

A single inference host can handle several roles. Reusing a model can reduce reloads. Measure the workload on the intended host before splitting roles across nodes. The [laptop study](runbooks/laptop_model_profile.md) records earlier hardware-specific results. Its Granite assignments describe that experiment.
