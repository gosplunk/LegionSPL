# LegionSPL documentation overview

## Choose a starting point

| Goal | Guide | What to verify |
| --- | --- | --- |
| Set up a controller | [Initial setup](runbooks/initial_setup.md) | A saved provider, a working Splunk connection and a usable profile |
| Ask a question | [First investigation](first-investigation.md) | Compare the rows with an independent search |
| Understand a field choice | [Customer field knowledge](runbooks/customer_domain_grounding.md) | Index, sourcetype, field meaning and coverage |
| Change a model | [Model strategy](model_strategy.md) and [roles](models-role-reference.md) | The selected provider, tag and actual execution route |
| Diagnose failures | [Health check](runbooks/health_check.md) | Which layer failed and when it last worked |
| Upgrade | [Version 2.0.0](project/v2_0_0.md) | Preserve configuration and check an existing question |

## Follow a request

Read [system design](architecture/system_design.md) for the controller and its dependencies, then [SPL construction](architecture/two_model_spl_pipeline.md) for the conditional stages. The [technical deep dive](whitepapers/technical_deep_dive.md) covers execution and evaluation.

## Interpret the evidence

The [internal](project/internal_spl_benchmark.md), [Linux](project/linux_spl_benchmark.md) and [live domain](project/live_domain_spl_benchmark.md) benchmarks answer different questions. Compare runs only when scope, data and scoring match. Release notes and lab records describe their own versions.
