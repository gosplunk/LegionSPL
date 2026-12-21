# LegionSPL

**Local AI for Splunk · Multiple models. One investigation.**

Current release: [v2.0.2](https://github.com/gosplunk/LegionSPL/releases/tag/v2.0.2) · [Release notes and upgrade steps](docs/project/v2_0_2.md)

LegionSPL is a local investigation assistant for Splunk. Ask a question in plain English and follow it from the search plan through the executed SPL to the rows behind the answer. The analyst can inspect the time range, challenge a field choice, and reproduce the result in Splunk.

Consider a question that sounds simple. **Which Windows event IDs occurred most often yesterday?** Before writing SPL, someone has to decide which logs count as Windows events, which field holds the event ID in each source, and what “yesterday” means in the search account’s time zone. A query can run successfully and still answer the wrong question. LegionSPL brings those decisions into the investigation.

LangGraph coordinates the work. Local models can interpret the request, write SPL, critique a candidate, and explain the evidence. Application code handles supported search patterns and enforces policy before dispatch. Splunk executes the search through MCP. The model that writes the query never gets to decide for itself whether that query is allowed to run.

![LegionSPL investigation workspace before the first question](docs/images/current/investigation.png)

## Start Here

| If you want to… | Start with… |
| --- | --- |
| Install LegionSPL and connect your environment | [Initial setup guide](docs/runbooks/initial_setup.md) |
| See what happens between a question and an answer | [Walk through an investigation](#walk-through-an-investigation) |
| Verify your first result against Splunk | [First investigation](docs/first-investigation.md) |
| Choose models for your hardware | [Model assignments and profiles](#model-assignments-and-profiles) |
| Teach LegionSPL what local fields mean | [Data Domains and field mappings](#how-legionspl-learns-about-your-environment) |
| Browse the complete operator guides | [Documentation site](https://gosplunk.github.io/LegionSPL/) |

## What This Project Is

LegionSPL is designed for analysts who want help building and checking Splunk searches while keeping control of their data and model infrastructure. The controller, inference server, and Splunk instance can run on separate machines. A single Ollama server is enough to start.

- **Investigation** is the path for questions that require evidence from your Splunk environment. Inspect the executed query and returned rows alongside the explanation.
- **Ask Model** is useful for general questions such as “When should I use `eventstats` instead of `stats`?” A response here alone cannot establish what happened in your environment.
- **Case Workspace** gives analysts a place to organize investigation work. A case or security review does not authorize an automated response.

The investigation path is read-only. Use a Splunk identity with permissions limited to the data the investigation needs. Administrative features such as configuring a synthetic data destination are separate from the analyst search workflow.

## Quick Start

Use a Linux host with Git, Make, Python 3, Docker Engine and Compose v2. For a connected investigation, have a reachable Ollama host with a model installed and a Splunk MCP connection with read-only permissions.

```bash
git clone https://github.com/gosplunk/LegionSPL.git
cd LegionSPL
export AGTSMITH_UID=$(id -u)
export AGTSMITH_GID=$(id -g)
make docker-deploy-up
```

Open [first-run setup](http://127.0.0.1:8787/setup/first-run) on the host and create the initial administrator. Keep the UI on a trusted network. See the [setup guide](docs/runbooks/initial_setup.md) for remote access, connection checks and persistence.

The commands above build the checked-out revision. For the exact published release, run `git checkout v2.0.2` after entering the repository and before building. If you are upgrading, back up the configuration and data volumes first.

For disconnected installations, stage the images, model files, and dependencies on a connected system before transfer. The [offline investigation kit guide](packaging/customer/START_HERE.md) covers installation from a prepared kit. A Git clone alone does not include model weights.

## Walk Through an Investigation

Start with a question whose answer you can verify independently.

> In index web, how many events did each sourcetype produce yesterday?

Use an index your search account can read. Here is one reference search for the question. The exact SPL LegionSPL produces may differ.

```spl
index=web earliest=-1d@d latest=@d
| stats count AS events BY sourcetype
| sort 0 - events
```

### 1. Identify what the analyst wants

The population is events in `web`. The measure is a count of events. The grouping field is `sourcetype`. The requested output is one row per sourcetype. A single count for the entire index would lose the distinction the analyst asked for.

The time bounds matter too. The example covers the previous calendar day, from midnight to midnight in the search time zone. A rolling 24-hour window would return a different population for most of the day.

### 2. Choose a search path

A supported request can be compiled directly from its structured meaning. Other requests can use the SPL Writer to turn a plan into candidate SPL. The selected workflow, routing settings, and available field information determine which steps run. If the scope is ambiguous, the useful next step may be a clarification.

This distinction matters when you evaluate a model. If a compiler supplied the query, a correct result demonstrates application behavior. To credit the writer, verify that the model was invoked and that its output became the executed search.

### 3. Review the search before execution

Compare the proposed search with the question. Does it use the right source? Did the time range survive? Is it counting events or distinct values? Reviewers can identify problems and propose changes. The application still applies deterministic checks before sending a permitted search to Splunk.

### 4. Read the evidence

Suppose Splunk returned these **illustrative rows**.

| sourcetype | events |
| --- | ---: |
| access_combined | 8,400 |
| nginx:access | 1,600 |

The two groups account for 10,000 events. The first contributed 84% of that total. These rows alone cannot tell you how many people visited the site or how many requests failed. Those questions need additional fields and a different search.

### 5. Change one requirement and check the result

Ask “What percentage of yesterday’s events did each sourcetype contribute?” The search needs a denominator while preserving both rows.

```spl
index=web earliest=-1d@d latest=@d
| stats count AS events BY sourcetype
| eventstats sum(events) AS total
| eval percent=round(100*events/total, 2)
| table sourcetype events percent
| sort 0 - events
```

Here, `stats` creates the groups and `eventstats` adds the total to each group. Replacing the second command with `stats sum(events)` would collapse the groups into one row. Adding `BY sourcetype` to the denominator would give every group 100%. Both mistakes can produce valid SPL. Looking at the rows exposes the error.

## How It Works

LangGraph represents an investigation as a set of steps with conditional routes. The **Runtime** rail shows the investigation journey. The list of available steps is broader than the path a particular request takes.

| Stage | What happens | What to inspect |
| --- | --- | --- |
| Guardrails and planning | Check the request and turn the question into a structured plan. | Source, time bounds, measure, grouping, and requested output |
| Field discovery and binding | Relate the analyst’s terms to fields available in the selected sources. | Which physical field represents the concept in each source |
| SPL construction | Compile a supported pattern or ask the writer to produce a candidate. | The origin of the SPL and any assumptions it makes |
| Review and repair | Check intent, security concerns, field choices, and search policy. Route eligible failures for repair. | Which changes were made before execution |
| Splunk query | Dispatch an approved search through Splunk MCP. | Executed SPL, search scope, and returned rows |
| Evidence and summary | Assess whether the results support the requested conclusion and explain remaining gaps. | Whether the answer can be reproduced from the evidence |

### Why use multiple models?

Planning an investigation, writing SPL, and interpreting a result are different jobs. A model might understand the analyst’s intent but use the wrong aggregation. Another might generate valid syntax but miss the difference between a count of records and a count of users. Separate assignments let you change one part of the workflow and measure its effect.

1. **Planner and Planner Fallback** — The planner structures the request. The fallback can retry when the primary call fails or its output cannot be used.
2. **SPL Writer and Query Repair** — The writer builds a candidate. Repair can revise a candidate when validation identifies a problem.
3. **Regex / REX Specialist** — Can inherit the writer or use a dedicated model for extraction work. Prefer an existing structured field when it already answers the question.
4. **Analyst and Security Reviewers** — Examine whether the search addresses the question and flag security concerns. Deterministic validation still controls execution.
5. **Peer Reviewers** — Provide additional review when the route calls for it. A straightforward request can skip these calls.
6. **Evidence and Continuation Reviewers** — Assess the returned evidence and whether further investigation is warranted on workflows that support it.
7. **Final Summary** — Explains the result for the analyst, including limitations of the evidence.

A role is a responsibility. Several roles can use the same model. Assigning a model does not mean it is loaded into memory or called for every question. See the [role reference with implementation links](docs/models-role-reference.md).

## How LegionSPL Learns About Your Environment

An index name tells you where records live. It rarely tells you which field represents an account, a result code, or a measurement. **Data Domains** connects the vocabulary analysts use to the sources their Splunk account can search.

- **Discovery** builds an environment profile from accessible indexes, sourcetypes, and fields. Check the last successful build before relying on a newly added source.
- **Local definitions** let an operator record a case-sensitive field name, its meaning, and aliases for a particular index and sourcetype. These notes survive profile regeneration.
- **Binding** chooses a physical field for the requested concept. For supported workflows, Splunk can check candidate mappings against the data before the result is used.
- **Refresh** updates the discovered profile. The default automatic interval is one hour, with four-hour and daily options. Verify the last successful refresh when access or source definitions change.

Return to the Windows example. One source might expose `EventCode`, another `EventID`. Searching only the first field could omit an entire source. Check each field’s local meaning and coverage before combining the counts. A source with no populated ID field should be investigated separately.

These mappings improve the context available to future searches without retraining the model. The [field knowledge guide](docs/runbooks/customer_domain_grounding.md) explains source-specific mappings, competing candidates, and how to verify them.

## First-Time Setup and Screenshots

### Sign in

![LegionSPL sign-in screen](docs/images/current/login.png)

Create the first administrator on a trusted network. On a fresh installation, open the alert bell and select **Open Connections**. Version 2.0.0 treats an empty configuration as **Setup required**. A saved connection that fails its check still warrants investigation.

### Step 1. Connections

Open **Settings → Configuration → Connections**. Verify each service from the network where the application runs.

| Connection | Example | What it establishes |
| --- | --- | --- |
| Ollama | `http://MODEL_HOST:11434` | Which models the server advertises |
| Splunk management | `https://SPLUNK_HOST:8089` | The management endpoint for the target instance |
| Splunk MCP | `https://SPLUNK_HOST:8089/services/mcp` | The MCP endpoint used for authenticated tool calls |

Replace the example hosts with your own. Inside a container, `localhost` refers to that container. If a browser on your laptop can reach Ollama but LegionSPL cannot, check the address, routing, and firewall from the deployment host and container.

### Step 2. Models

![LegionSPL role assignments before a provider is connected](docs/images/current/models.png)

Choose an installed model for each required role and save the assignments. Check the exact tag on the selected provider. A successful inventory check tells you the model is present. A short investigation is still needed to establish that it can generate useful SPL.

### Step 3. Environment

![Data Domains before the first environment build](docs/images/current/environment.png)

Verify Splunk Search, choose **Build Data Domains**, and review the discovered sources. If a known index is missing, check permissions and the profile’s last refresh before changing the planner. Finish with the [first investigation walkthrough](docs/first-investigation.md).

## Model Assignments and Profiles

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

[Full model setup and pull commands](docs/model_strategy.md)

On a smaller machine, start by measuring one question twice. Record cold-start time separately from a warm response. If switching between reviewers causes repeated model loads, try sharing a model across roles and compare both latency and answer quality. Keep the question, search window, and dataset fixed.

## Running It

Run these commands from the repository root.

| Command | Purpose |
| --- | --- |
| `make docker-deploy-build` | Build a deployment image for the current source revision. |
| `make docker-deploy-up` | Build and start the standard deployment on port 8787. |
| `make docker-deploy-up-nvidia` | Use the NVIDIA deployment variant on a prepared host. |
| `make docker-deploy-logs` | Inspect deployment logs when startup or a connection check fails. |
| `make docker-deploy-down` | Stop the deployment. Preserve named volumes if you intend to reuse the configuration. |

The controller can use a remote inference server. Running the web application does not require a local GPU. See the [setup guide](docs/runbooks/initial_setup.md) for prerequisites and the [health check](docs/runbooks/health_check.md) for post-install verification.

### Key Routes

Append these paths to your LegionSPL base URL. Available pages depend on account permissions and configuration.

| Path | Purpose |
| --- | --- |
| `/mcp` | Ask a Splunk question and inspect its results. |
| `/investigation` | Open the investigation entry point. |
| `/cases` | Review case work. |
| `/configure` | Manage connections, roles, environment, and advanced settings. |
| `/environment` | Review environment information where enabled. |
| `/spl-assets` | Open the SPL Asset Repository. |
| `/learning` | Review SPL optimization work. |
| `/architecture` and `/langgraph-graph` | Explore system components and the investigation graph. |
| `/docs` | Open documentation from the application. |

### Configuration and persistence

The repository includes [example configuration](config/ui.env.example). Host-based development uses `config/ui.env`. The deployment container uses a separate configuration volume, so changing a host file may have no effect on the running UI. Keep credentials, tokens, and local runtime state out of Git.

Existing `AGTSMITH_` settings and the Splunk app identifier are retained for compatibility. For the optional native integration, follow the [Splunk app installation guide](docs/runbooks/splunk_app_install.md).

## Troubleshooting an Answer

| What you see | What to check first |
| --- | --- |
| Ask Model answers, but an investigation fails | Check Splunk MCP authentication and tool access separately from inference. |
| A model is installed but unavailable to a role | Compare the exact model tag and provider with the saved assignment. |
| The right index appears, but a field is missing | Inspect a sample event, its sourcetype, field extraction, and local definition. |
| A search returns zero rows | Repeat the search under the same role and time bounds. Check source coverage before concluding nothing happened. |
| Counts differ from Splunk Web | Compare calendar boundaries, time zone, filters, and whether the query counts events or distinct values. |
| A summary makes a stronger claim than the rows support | Identify the missing field or comparison and ask a narrower follow-up. |

## Benchmarks and Evaluation

There are three different questions worth measuring.

1. **Can the model write SPL?** Save the writer’s first candidate before retries or repairs. Record the exact model tag, prompt context, and whether a deterministic path handled the request.
2. **Does the executed search return the right result?** Run an independent reference search against the same data and fixed time window. Compare the requested columns, grouping keys, values, and any ordering the question requires.
3. **Did the analyst receive a supported answer?** Check that the summary reflects the returned rows and acknowledges missing evidence. A correct search can still be summarized incorrectly.

Keep first-attempt and repaired results separate. Record infrastructure failures separately from invalid SPL and valid searches that return the wrong answer. To evaluate generalization, try an unfamiliar sourcetype or a new combination of operations while retaining a set of previously solved questions to catch regressions.

For example, the percentage exercise above should produce one row per sourcetype, preserve the event counts, and sum to approximately 100% after rounding for a nonempty result. Checking the sum alone would miss swapped percentages. Compare each group with its reference value.

See the [internal SPL benchmark](docs/project/internal_spl_benchmark.md), [Linux benchmark](docs/project/linux_spl_benchmark.md), and [live domain benchmark](docs/project/live_domain_spl_benchmark.md) for evaluation designs. Historical results apply to their recorded data and configurations. Private workers, site credentials, training datasets, and internal evaluation records are excluded from this public source tree. Some research scripts require separate fixtures.

## Documentation Reading Order

1. [Initial setup](docs/runbooks/initial_setup.md) and [first investigation](docs/first-investigation.md)
2. [Model roles](docs/models-role-reference.md) and [customer field knowledge](docs/runbooks/customer_domain_grounding.md)
3. [System design](docs/architecture/system_design.md) and [LangGraph evaluation](docs/architecture/langgraph_eval_optimization.md)
4. [Daily operations](docs/runbooks/daily_ops.md) and [health checks](docs/runbooks/health_check.md)
5. [Release history](CHANGELOG.md) and [contributing](CONTRIBUTING.md)

## License

LegionSPL is distributed under the [Apache License 2.0](LICENSE). Check the terms for any model weights and external datasets you choose to use.
