# Optional Regex / REX Specialist

`regex_sme` is a logical LangGraph role. A dedicated regex model is optional.
The default `inherit` mode uses the configured SPL Writer model through a
separate Regex SME node, with its own prompt, typed contract, health resolution,
and metrics. A capable single model therefore serves both responsibilities.
`explicit` mode assigns a dedicated specialist through the existing model client.
Both modes use the same contract, native qualification, and deterministic assembly.

Named [model providers](model-providers.md) now let each explicit role select a
connection and exact model ID. Inheritance copies both from SPL Writer.
OpenAI-compatible and Ollama assignments follow the same extraction validation
path; a dedicated compatible endpoint has no implicit Ollama fallback. The
environment settings below remain the backward-compatible legacy representation.

Configuration → Models includes **Regex / REX Specialist**. Choose **Use SPL
Writer model** to inherit, or assign an exact model identifier and optionally its
endpoint using the existing assignment editor. The role does not add a required
model to recommended stacks. Inherited assignments remain satisfied by the writer.

The persisted configuration follows the application's existing environment schema:

```dotenv
REGEX_SME_MODE=inherit
REGEX_SME_MODEL=
REGEX_SME_HOST=
```

For a dedicated model, set `REGEX_SME_MODE=explicit` and
`REGEX_SME_MODEL=<configured-model>`. `REGEX_SME_HOST` optionally selects a
separate HTTP(S) endpoint; a blank endpoint uses the primary model host. Existing
installations need no migration: missing mode defaults to `inherit`. Switching
back to inheritance clears the dedicated assignment. Credentials remain in the
existing secret configuration and never appear in role telemetry.

The writer owns extraction placement, input fields, capture names and types,
casts, field flow, and all SPL analytics. It emits deterministic slots such as
`__LEGION_REX_SLOT_rx0__` with versioned extraction requirements. The graph runs:

```text
SPL Writer → detect slots → resolve Regex SME → generate patterns
           → validate patterns → assemble slots → normal SPL gates → Splunk
```

Queries without `rex` bypass specialist generation. Structured `spath` extraction
stays on the existing deterministic path. Multiple `rex` slots run sequentially.
Legacy inline writer `rex` payloads are treated as extraction metadata and
replaced with slots before specialist synthesis; they are never trusted as the
specialist result.

The closed `1.0` request contract includes the slot identity, input field,
requested captures and semantic types, bounded exact representative evidence, intent,
and null/row-retention policies. The closed response includes only `version`,
`slot_id`, `pattern`, `captures`, `confidence`, and `caveats`. Abstention uses
`pattern=null`, no captures, and zero confidence. Complete SPL and unknown fields
are rejected. Pattern capture names and types must exactly match the request.

Representative evidence comes from exact bounded field-discovery values. Display
snippets that normalize whitespace or clip events are not regex grounding. Oversize
values are discarded. If an initial optimization omitted raw samples, the regex
controller can perform one bounded read-only source sample (five seconds, no
retry). Derived non-raw fields without exact representative values fail for
insufficient grounding.

Validation does not treat a local regex engine as Splunk authority. Bounded
synthetic searches exercise Splunk's native `rex` engine against representative
values and return aggregate qualification counts. The provider grammar omits the regex string length keyword for compatibility
with existing Ollama grammar generation; strict local validation still enforces
the 2,048-character maximum before native validation or assembly. Pattern length, sample count,
sample length, engine controls, match effort, recursion, and request duration are
bounded. The assembler replaces exact quoted slot literals only, rejects missing,
duplicate, or unexpected slots, and safely encodes patterns. Final SPL goes
through the normal policy/parser/execution gates. Unresolved regex sentinels are
also blocked at the shared execution boundary, before any Splunk request.

The writer never rewrites specialist output. The compact investigation journey
shows **Regex Extraction** as a separate logical stage, even when it uses the
same physical model as the writer. Detailed state carries contract and validation
evidence; normal stage logs retain counts, role/mode/model, duration, validation,
assembly status, and zero retries without representative events or credentials.

An explicit missing, unhealthy, or misconfigured specialist fails visibly. It
never falls back to the writer. Choose **Use SPL Writer model** or repair the
explicit assignment in Configuration → Models. Abstention, insufficient evidence,
invalid captures, failed native qualification, unsupported `rex` forms, and
unresolved slots block execution with a reason code.

Initial limits are eight sequential slots, eight representative values per slot,
2,048 characters per value and pattern, and a five-second native qualification
budget. The supported delegated domain is single-match named-capture `rex`
(`max_match=1` or omitted) with event retention and null handling; unsupported
forms fail closed. Existing provider support is reused rather than expanded by
this role. Native qualification requires a working Splunk MCP connection; the
ordinary parser uses its existing independent direct REST credentials when
available.
