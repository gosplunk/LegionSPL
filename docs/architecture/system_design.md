# Legion - System Design

> The model-assisted route is conditional. Supported requests can use a deterministic compiler. Use the executed query and stage evidence to identify the path taken. [Model profiles](../model_strategy.md) describe the built-in choices, which saved settings can override.

## Purpose
This document is the concise implementation reference for Legion. It describes the current runtime components, the control model, and the boundary between what exists today and what is planned later.

## Current Runtime
- Controller node: Linux host, for example a Raspberry Pi or small server
- Primary inference node: a reachable Ollama host
- Optional edge inference helper: small LLM on an edge device for lightweight routing, question splitting, and confidence pre-checks
- Data plane: Splunk plus Splunk MCP
- User surface: authenticated web UI, documentation portal, architecture page, and artifact browser
- Offline optimization plane: gold-corpus, eval-prompt, and topology-experiment runner used to tune LangGraph outside the live request path

```mermaid
flowchart LR
    A[Analyst Question] --> B[Linux Controller Host]
    B --> C[LangGraph Orchestration]
    C --> D[Ministral Planner + Gemma 4 31B Writer + Foundation-Sec Review]
    D --> E[Deterministic Policy Gate]
    E --> F[Splunk MCP]
    F --> G[Splunk Data]
    G --> H[Evidence Reviewer<br/>Foundation-Sec]
    H --> I[Continuation Control<br/>Gemma 4 31B]
    I --> J[Final Summary<br/>Foundation-Sec]
    J --> K[Analyst UI]
```

## Responsibilities By System
### Linux Controller Host
- Runs the web server and session-auth layer
- Handles first-run credential bootstrap and local user management
- Records query audit entries for web-triggered investigations
- Executes LangGraph orchestration
- Applies deterministic policy and tool validation
- Calls Splunk MCP and assembles the analyst response
- Serves documentation and artifacts

### Ollama Host
- Runs the assigned LLM roles
- Provides remote inference over LAN

### Optional Edge LLM Helper
- Runs a small model close to the controller on an edge device
- Is explicitly optional and disabled by default in runtime configuration
- Best suited for:
  - intent pre-classification
  - Windows/Linux/web/cloud routing
  - split-query planning for cross-platform questions
  - low-cost confidence or escalation hints
- Does not replace the primary planner, SPL writer, or reviewer path on the main inference host

### Splunk And Splunk MCP
- Provide read-only retrieval
- Provide metadata for Data Domains
- Remain the source of truth for evidence

### Case Memory And Investigation Timeline
- PostgreSQL-backed case storage now persists investigation cases, nodes, and parent/child pivot relationships
- Every investigation and follow-up pivot can be reopened from saved state without rerunning Splunk
- The Investigation Drawer and Case Workspace both render this durable case memory as analyst workflow state rather than transient browser state

## Recommended model roles

**Recommended for SPL generation, query repair and inherited Regex / REX extraction: Gemma 4 31B** (`gemma4:31b-it-q4_K_M`). The other roles use the assignments below. A compiled search can skip model generation.

| Role | Expected Ollama tag |
| --- | --- |
| SPL Writer, Query Repair and inherited Regex / REX | `gemma4:31b-it-q4_K_M` |
| Planner | `ministral-3:14b-instruct-2512-q4_K_M` |
| Planner Fallback and Analyst Reviewer | `TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M` |
| Peer Reviewer 1 | `gpt-oss:20b` |
| Peer Reviewer 2 and Continuation Reviewer | `gemma4:31b-it-q4_K_M` |
| Security Reviewer, Evidence Reviewer and Final Summary | `hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest` |


See [model strategy](../model_strategy.md) for version scope, profiles and installation commands.

## Control Model
- Agent roles collaborate, critique, and summarize
- The controller validates execution before Splunk tool access
- A small edge model can optionally classify or split questions before the main planner runs
- Splunk access is bounded to approved read-only paths
- One automatic continuation pass is allowed
- Deeper continuation requires analyst approval
- Fail-closed guardrails prevent unsafe execution
- Peer-review stages are conditional and only run when the reviewer does not cleanly approve the writer output

```mermaid
flowchart TD
    Q[Question] --> ER[Optional Edge Router]
    ER -->|simple route or split hint| P[Planner]
    Q -->|edge helper disabled| P
    P --> W[SPL Writer]
    W --> S[Security Reviewer<br/>Foundation-Sec]
    S -->|clean approval| G[Deterministic Gate]
    S -->|contested or revised| P1[Peer Reviewer 1]
    P1 --> P2[Peer Reviewer 2]
    P2 --> G
    G --> X[Splunk MCP Execution]
    X --> E[Evidence Reviewer<br/>Foundation-Sec]
    E --> C[Continuation Reviewer<br/>Gemma 4 31B]
    C -->|one auto follow-up max| G
    C -->|deeper than first follow-up| A[Analyst Approval]
    C --> F[Final Summary<br/>Foundation-Sec]
```

## Data And RAG Layers
- Portable RAG ships with the product
- Data Domains are built from the live Splunk environment
- Personalization merges portable RAG with the environment profile
- Query writing, repair, and validation now use per-domain environment semantics, including field inventory learned at the `index + sourcetype` level
- Generic canonical SPL is treated as a starting point only; runtime rewriting and validation force the final query back onto discovered local domains whenever possible

## SPL Optimization AI Engine
- The live runtime now includes a repository-backed SPL optimization surface
- The optimization engine generates reusable SPL asset drafts, benchmarks whether they improve future environment-aware SPL writing, and records them for operator review
- Approved assets move into the active SPL asset repository and are fed back into future SPL writing and investigation guidance
- The optimization workflow is still guarded:
  - drafts are reviewable
  - approval is explicit
  - runtime influence comes only from approved assets
  - repository history remains visible for audit and comparison

## Local Access And Audit
- First-run setup creates the initial local operator account before the rest of the UI is exposed
- Local roles are split as:
  - `analyst`: investigations only
  - `ops`: runtime configuration, validation, model assignment, and Data Domains controls
  - `admin`: all `ops` access plus local user management and query audit visibility
- Web-triggered investigations append a query audit record with operator identity, question, selected tool, and executed SPL when available
- This is local runtime access control and auditability, not enterprise IAM

## Current Scope
- Guarded, read-only Splunk investigation: supported
- Security-event triage: roadmap
- Respond: manual only
- Recover: manual only
- SOAR-driven response: roadmap

## Offline Optimization Layer
- Gold corpus generation uses the live LangGraph pipeline to capture reference intent, tool choice, SPL shape, and result behavior.
- Eval prompt generation derives wording variants from those gold cases.
- Topology experiments toggle reviewer, peer review, evidence review, summary, and repair stages offline.
- Experiment scoring compares support rate, intent match, query shape, result fields, row behavior, and latency.
- This layer improves the controller workflow without changing the live runtime path by default.

## Planned Next Layers
- Governed response orchestration
- SOAR and playbook dispatch
- Stronger identity and secret handling
- Richer branch visualization and analyst note-taking on top of the existing durable case timeline
- Broader metrics and benchmarking
- Optional edge-assisted routing and split-query planning for low-latency classification
