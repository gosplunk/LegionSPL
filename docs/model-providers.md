# Model providers

LegionSPL supports **Ollama** and **OpenAI-compatible Chat Completions** connections.
vLLM is the first compatible target. The compatible implementation has automated
fixture coverage; **live vLLM qualification is pending** for this installation.
There is no native Amazon Bedrock integration or Bedrock control.

## Connect vLLM

1. Open **Settings → Configuration → Connections → Model providers → Add connection**.
2. Select the **vLLM** runner card, give the connection a name, and enter the
   existing server's base URL, for example `http://vllm-host:8000/v1`. A reverse
   proxy prefix works: `https://inference.example/team/v1`. If the final `/v1`
   is omitted, Legion appends it once. Do not include `/chat/completions`,
   `/models`, URL credentials, query parameters, or fragments.
   The address must be reachable from the Legion server/container; `localhost`
   refers to that environment. The displayed placeholders are examples, never
   saved defaults.
3. If required, choose **Enter replacement key** and enter the API key. Saved keys
   never return to the browser. Changing the endpoint or adapter prevents retaining
   the old key: enter a key for the new address or choose **Use no API key**.
4. Use **Discover models**, then select **Model for generation test**. Discovery
   does not generate text. No model is silently chosen for a generation test.
   When discovery is unsupported, select **Enter a model ID manually…** or expand
   **Advanced connection options** to save exact IDs. No Ollama tag suffix is added.
5. Run **Test connection & generation**, then **Save connections**. Inspect the
   four independent outcomes: connectivity/authentication, discovery, ordinary
   generation, and structured output. Tests send only a small synthetic prompt.
6. In **Models**, choose the model under its named connection and save the role
   assignments. Identical IDs on different connections are distinct choices.
   Keep Writer/Repair thinking controls at **Default** for compatible servers.

The existing endpoint must serve Chat Completions with a working chat template
and JSON-schema `response_format` support. Legion does not install a server,
download a model, provision a GPU, or contact public services on startup.

Choose **Ollama** for the existing Ollama adapter, or **Other compatible**
for generic compatible servers. vLLM, llama.cpp, LM Studio, and LocalAI are persisted
runner presets on the same compatible adapter, not additional transports. A preset
does not certify the endpoint: discovery, generation, structured-output support,
and application validation still require their existing checks. Existing compatible connections without a
runner remain **Other compatible**, regardless of their names or URLs.
Runner edits stay in the draft, invalidate test results, and preserve custom URLs.
**Revert changes** restores the saved connection. **Assigned to N roles** expands
to show the roles and removal requirements; affected role references/model IDs are
validated before saving. Failed validation or persistence leaves the working
configuration intact. Availability on a changed endpoint still requires a check.

## Configuration and migration

Connections extend `config/inference_nodes.json` (schema version 2). Existing
node IDs, Ollama settings, and telemetry associations are retained. A connection
has `id`, `display_name`, `provider_type` (`ollama` or `openai_compatible`),
`runner` (`ollama`, `vllm`, `llama_cpp`, `lm_studio`, `localai`, or `openai_compatible`),
`base_url`, `enabled`, `model_ids`, and a private `api_key_secret_ref`.
Credentials use the existing `config/inference_node_secrets.json` store (0600),
with retain/replace/clear semantics. Registry and secret writes are staged and
rolled back if a write fails. Their first provider save preserves
`.pre-providers` backups with restricted permissions.

Role pairs are persisted as JSON in `MODEL_ROLE_ASSIGNMENTS` in the existing
`config/ui.env` configuration. Example, with connection IDs already registered:

```dotenv
MODEL_ROLE_ASSIGNMENTS='{"OLLAMA_MODEL_QUERY_WRITER":{"connection_id":"vllm-lab","model_id":"org/exact-served-model"},"OLLAMA_MODEL_QUERY_REPAIR":{"connection_id":"ollama-local","model_id":"existing-model:tag"}}'
REGEX_SME_MODE=inherit
```

The historical `OLLAMA_MODEL_*` role key names remain for compatibility; they
do not restrict the assigned provider. The picker manages these pairs, so users
normally need not edit JSON. Partial API updates preserve unrelated pairs.

Before a registry is saved, legacy `OLLAMA_HOST` and model settings resolve to
deterministic legacy connection IDs without a write or network request. Saving
connections materializes the same effective assignments and keeps the old host
and model environment fields for rollback. Repeating migration preserves the
pairs. Existing legacy comma-separated planner fallback lists retain their
ordered semantics and connection; a compatible server's model ID containing a
comma remains one exact ID.

Assigned connections cannot be deleted or disabled until their roles are
reassigned. A missing or invalid connection is visible and repairable; it never
causes automatic replacement. Recommendations remain Ollama-specific hints and
never overwrite assignments or create tags on a compatible provider.

## Execution and validation

All configured investigation roles use the existing shared client boundary
(`call_ollama_json` retains its historical import name). It resolves the logical
role to a connection/model pair before choosing transport. Planning, configured
planner fallback, writing, repair, reviews, summary, and Regex use that boundary.
Legacy summary and SPL Optimization role calls share it too. Separately
configured edge classifiers, embedding services, and optimization-only helper
settings remain their existing Ollama integrations; they are not implicitly
rerouted by a Models role assignment. Training/evaluation tooling is unchanged.

An investigation freezes assignments, endpoints, credentials, and existing
runtime controls before execution. Later saves affect new investigations in
this process. There is no distributed activation acknowledgement or claim that
an Active model is loaded or processing a request.

Regex **Inherit** resolves both Writer connection and model through a separate
Regex SME node. Regex **Explicit** uses its assigned pair without fallback.
Both use the same typed extraction contract, capture checks, native Splunk
qualification, deterministic quoting/assembly, and final SPL gates. Unresolved
or invalid regex slots remain non-executable. SPATH bypasses Regex. A valid HTTP
response or JSON object does not prove a valid query.

Compatible generation uses the existing pinned `httpx` 0.28.1 / `httpcore` 1.0.9
deadline transport, not a second SDK framework. `num_predict` maps to
`max_tokens`; temperature, seed, top-p, stop, and supported penalties are sent
deliberately. `num_ctx` and `keep_alive` are never sent to compatible endpoints.
Context capacity and model lifecycle belong to the serving endpoint. Explicit
Ollama thinking switches are not portable and produce an actionable unsupported
capability error instead of being silently ignored.

JSON-schema requests are validated locally with `jsonschema` in addition to the
existing application contracts. Malformed output, missing final content,
refusal/tool responses, incomplete generation, and schema violations fail.
Separate `reasoning` / `reasoning_content` is never parsed as the final answer.
The transport makes **zero automatic retries**. Existing bounded planner
fallback and application repair remain explicit and use their own assignments.
Cancellation and total request/investigation deadlines apply to both providers.
The current workflow requests non-streaming model responses; the existing UI
graph-progress SSE remains unchanged.

## Health, Ops, and qualification limits

Loading Settings performs bounded discovery health checks only. It does not
trigger inference. Explicit synthetic tests distinguish discovery from a
successful generation and a schema-constrained sample. The structured sample
intentionally asks for a value that conflicts with the schema; the returned
value must satisfy the schema. This is sample evidence, not proof that every
schema or model output is correct.

Qualification evidence is memory-only, expires after 120 seconds, and is bound
to connection ID, provider, runner, URL, credential, model, and TLS settings. A recent
successful manual-model test can establish availability where discovery remains
unsupported. Edits invalidate stale evidence. No raw Splunk events or credentials
are included in provider diagnostics. Usage and timing are recorded when
reported; unsupported load/residency measurements are unavailable.

Ollama connections retain their management APIs and measured residency. Compatible
connections never receive Ollama version/tags/ps/load/unload/log requests; Ops
shows endpoint-managed lifecycle and unavailable host/GPU telemetry.

To qualify another compatible server, repeat the four synthetic checks, then
use isolated assignments for a grounded non-regex investigation, a regex
investigation through native Splunk validation, and a mixed-provider run.
Record the server/model versions and results. Do not treat the OpenAI-compatible
label or fixture tests as evidence of live compatibility. Authentication failure,
missing endpoint/model, deadline exhaustion, unsupported schema/options, and
invalid output have distinct bounded errors; none changes providers implicitly.

A future native Bedrock adapter belongs at the provider dispatch in the shared
client/transport module, with its own authentication and capability checks while
reusing role resolution, frozen configuration, and application validation. It
must not masquerade as an OpenAI-compatible endpoint.

Official protocol references used for this implementation:
[vLLM structured outputs](https://docs.vllm.ai/en/latest/features/structured_outputs/)
and [vLLM OpenAI-compatible server](https://docs.vllm.ai/en/latest/serving/online_serving/openai_compatible_server/).
