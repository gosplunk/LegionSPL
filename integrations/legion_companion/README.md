# Mounted Legion companion integration — 1.1

The adapter is initialized by `scripts/web_ui_server.py` through `runtime.initialize`. The historical `server_mount.patch` is retained as the Prompt 1 preparation contract; **do not apply it again**. Current source contains the guarded GET/POST dispatch hooks, server factory, normal-session Configuration API and small Save action. Deployment and live qualification are tracked only in `docs/runbooks/splunk_companion_design.md`; the Investigation record remains `docs/runbooks/investigation_end_to_end_repair.md`.

## Managed deployment

The Legion service owns a private 0700 directory at `/app/config/companion` (or an explicit `LEGION_COMPANION_CONFIG_DIR`). `managed.json` is operator-installed, not writable through the browser. It binds `api_url`, `web_url`, `legion_url`, `ca_bundle`, `workspace_id`, `instance_id`, `origin_instance_id`, approved one-to-one `principal_mappings`, `execution_principals`, the verified `search_execution_principal`, and optional `tls_cert_file`/`tls_key_file` for the separate HTTPS listener. Preserve the existing HTTP listener and deployment volumes. Endpoint destinations entered in Configuration must exactly match these managed origins.

`settings.json` contains enabled state, display name, the existing `splunk-primary` association, approved mappings and encrypted secrets. Fernet ciphertext is stored under `secrets.splunk` (the dedicated native integration Authorization value) and `secrets.legion` (the dedicated reverse bearer). Its random 0600 `secrets.key` stays in the private configuration volume. Existing model-node secrets were inspected and are not assumed encrypted; this adapter does not reuse or alter those plaintext files. Back up the encryption key and ciphertext together, outside source. No secret is returned to the browser. Native Splunk stores the reverse bearer using `storage/passwords`, realm `legion_companion`, username `integration`.

Native local companion configuration must bind the same workspace, native instance ID and Legion origin, and register the dedicated integration identity and exact principal map. Only read/publish companion capabilities are required by the integration account; it needs no search or collection access. Native collection ACLs remain admin-only, with all analyst access mediated by the broker and current case policy.

Use the existing Docker deploy script from a clean integrated worktree after ownership, backup and image preflight. Do not copy source into a running container. A separate application-scoped CA/front door is provided under `tools/companion/deployment`; verify chain and SAN in both directions. Normal application traffic is HTTPS, not an SSH tunnel.

## Implemented hooks and constraints

- `Configuration` provides admin/session/CSRF protected candidate test/save, local disable, cached refresh, encrypted/write-only credential rotation, directional protocol/identity checks and per-capability readiness versus qualified receipts. Test connection creates nothing and runs no search/model.
- `Exporter` copies existing SQL workspace, nodes and authenticated root claims under the existing case-row transaction, public-projects the copied results, then freezes immutable exchange revision/source mappings in the private outbox database. Unknown historical ownership is unavailable, never inferred from session IDs or assigned to everyone. Source case privacy is registered before publishing and survives disabling. Original recorded authorship, notes, duplicates, SPL and absolute time are preserved.
- `Exchange`, `BrokerVerifier`/`HTTPSJSON`, `PublisherClient`, `Endpoint` and `Runtime` are constructed by the actual server factory. Every shared projection/import/read/operation revalidates current native case access, including while Legion is otherwise online. Shared imports never enter legacy SQL result/checkpoint/prompt stores. Continuation opens the same original identity, imported activities and protected authenticated attachment reads; an owner can explicitly open the current local Investigation without overwriting it.
- `Workflow` uses `case_workspace.collection_plan`, its signed saved checks, `case_workspace_store.create_operation` and the existing durable worker/parser/search/checkpoint path. One reviewed check runs at a time within the shared bounded allowance. No second planner exists. The legacy shared search credential is never delegated to a restricted requester: collection additionally requires an approved currently unrestricted native administrator.
- Retained review calls the existing typed security node with a zero-search budget and per-operation token/runtime/model limits in context variables. Original complete record units and bounded analyst-provided literal text are supported; incomplete/oversized unsupported units are unavailable rather than silently truncated. One model call is allowed per companion review, with exact consumed IDs, partial coverage, actual provider/model receipts and unchanged originals. The real image-analysis hook resolves an explicitly managed reference to an existing local role, verifies installed-model vision capability through metadata, and sends original image bytes through the existing bounded provider transport with one model call and zero searches. No configured vision role is manufactured and OCR is never substituted.
- Claims precede dispatch. Polling reads durable existing receipts. A lost worker/acknowledgment is uncertain and never redispatched. Save reopens the same prepared operation ID; collection/review controls retain the submitted payload and block new execution while unresolved. Agent Builder remains the planned non-executing placeholder.

## Historical preparation patch

`server_mount.patch` is the unchanged Prompt 1 review artifact, based on source `01bb8e50504a3dcbc490bac14e9abd21d52f499e`. Its original unmounted contract remains in Git history. It must not be applied to the current mounted source. Runtime installation and actual acceptance results are recorded in the canonical companion handoff, including the exact running image, endpoint identities, package and rollback.

## HTTP boundary

| Route | Authentication and effect |
|---|---|
| `GET /api/companion/v1/capabilities` | Scoped integration bearer; read only |
| `POST /api/companion/v1/import` | Bearer and registered requesting principal; current broker authorization; idempotent activity import |
| `POST /api/companion/v1/operations` | Bearer, live mapped access, exact base and durable claim; existing workflow only |
| `GET /api/companion/v1/operations/{id}?principal=...` | Bearer, original mapped owner and current case authorization; existing receipt only |
| `GET /companion/cases/{locator}` | Normal login and current online case authorization; protected projection |
| `GET /companion/publish?...` / `POST /companion/save` | Normal login, authorized coherent export and purpose/session-bound CSRF; explicit Save |
| `/api/config/companion` and `/test`, `/save`, `/refresh` | Normal administrator; mutations additionally require same-origin JSON and session CSRF |

Collection uses the original signed saved check, a context-local deadline and a cumulative accepted MCP response-byte allowance. Oversized responses are rejected before parsing/retention. This is an input-response budget, not a promise that serialized export wrappers occupy the same number of bytes. Retained review and image analysis have no search tool. An uncertain provider response consumes its reserved allowance and is never automatically resubmitted.
