# Model strategy

A role describes a job. The assigned tag identifies a model on a particular provider. The workflow decides whether to call it. For a supported compiled search, changing the writer may have no effect at all.

## Recommended roles

**Recommended for SPL generation, query repair and inherited Regex / REX extraction: Gemma 4 31B** (`gemma4:31b-it-q4_K_M`). The other roles use the assignments below. A compiled search can skip model generation.

| Role | Expected Ollama tag |
| --- | --- |
| SPL Writer, Query Repair and inherited Regex / REX | `gemma4:31b-it-q4_K_M` |
| Planner | `ministral-3:14b-instruct-2512-q4_K_M` |
| Planner Fallback and Analyst Reviewer | `TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M` |
| Peer Reviewer 1 | `gpt-oss:20b` |
| Peer Reviewer 2 and Continuation Reviewer | `gemma4:31b-it-q4_K_M` |
| Security Reviewer, Evidence Reviewer and Final Summary | `hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest` |

On one Ollama host, install `gemma4:31b-it-q4_K_M` once for all Gemma roles. The shorter `gemma4:31b` can resolve to a different build. The optional edge helper (`gemma3:1b`) and independent Ask Model preference (`inkling-2-mini:latest`) are outside this five-tag investigation stack.

Version 2.0.2 uses one Gemma build. When upgrading from v2.0.1, select `gemma4:31b-it-q4_K_M` for Peer Reviewer 2 and Continuation Reviewer to avoid a second Gemma download. Check saved roles in **Settings → Configuration → Models** before upgrading. Explicit provider assignments take precedence. Quality and Balanced select Gemma 4 31B for writing and repair. Constrained remains an opt-in Ornith 9B alternative for smaller hosts.

## Install the expected models

Run these on the Ollama server if all roles share one provider. For distributed inference, pull each tag only on its assigned server.

```bash
ollama pull ministral-3:14b-instruct-2512-q4_K_M
ollama pull gemma4:31b-it-q4_K_M
ollama pull hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest
ollama pull TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M
ollama pull gpt-oss:20b
ollama list
```

Use `make model-show` for local runtime assignments. A Docker instance has its own saved configuration. Check the UI there.

Ask Model has a separate assignment. A successful general chat only confirms that path. See the [role reference](models-role-reference.md) for when each reviewer participates.

## Choose an assignment

1. In **Settings → Configuration → Connections**, verify the model provider and its inventory.
2. Under **Models**, select an installed tag and save. Confirm the displayed assignment after reloading.
3. Use a question with known answers. Record the executed SPL and whether the writer actually generated it.
4. Change one assignment at a time. Compare the first candidate, final rows, elapsed time and memory use on the same input. Measure cold loads separately from warm calls.

For example, if a count is correct but a percentage always returns 100%, inspect the denominator in the generated SPL. If the SPL and rows are correct but the narrative mixes up the groups, examine evidence review and summary instead.

## Hardware and historical results

A single inference host can handle several roles. Reusing a model can reduce reloads. Measure the workload on the intended host before splitting roles across nodes. The [laptop study](runbooks/laptop_model_profile.md) records earlier hardware-specific results. Its Granite assignments describe that experiment.
