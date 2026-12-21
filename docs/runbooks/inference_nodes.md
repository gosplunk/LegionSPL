# Inference Nodes and Telemetry Agents

Legion's **Inference Nodes** registry also stores named model-provider connections.
Ollama connections retain the host telemetry described below. OpenAI-compatible
connections use the same IDs and secret store, with endpoint-managed lifecycle;
they do not use the Ollama telemetry agent. See [Model providers](../model-providers.md)
for connection/model role assignments, migration, vLLM setup, and qualification.

Legion models Ollama-capable machines as **Inference Nodes**. Splunk,
the controller/UI, Ollama, and accelerator hardware do not need to share a
machine or operating system.

## Deployment modes

### Simple deployment

Keep using `OLLAMA_HOST` exactly as before. When no explicit registry exists,
the controller creates a stable legacy node from that URL. Ollama remains fully
usable without a telemetry agent; the UI reports CPU, GPU, and logs as
unavailable instead of marking Ollama offline.

### Distributed deployment

Install the node agent beside each Ollama instance, then register each node in
**Configuration → Connections → Inference Nodes**. A typical layout is:

```text
Splunk host  <--MCP--  Legion controller
                           |-- Ollama API + agent on Windows GPU node
                           |-- Ollama API + agent on Linux GPU node
                           `-- Ollama API on Linux CPU-only node
```

The controller independently probes the configured Ollama URL and the optional
telemetry URL. One powered-off node does not affect other nodes.

## Normalized API

The agent exposes only authenticated, read-only version 1 endpoints:

- `GET /v1/health`
- `GET /v1/snapshot`
- `GET /v1/logs/recent?tail=200`
- `GET /v1/logs/stream?tail=200` (SSE)

Snapshots use `schema_version: 1` and include stable node identity, host OS and
architecture, normalized Ollama version/tags/loaded-model data, CPU metrics,
an array of accelerators, a bounded log-source description, and a source
timestamp. There is intentionally no command execution, file browsing, write,
or remote administration endpoint.

## Linux installation

From the repository checkout:

```bash
sudo ./scripts/install_inference_node_agent_linux.sh
sudoedit /etc/agtsmith/inference-node-agent.json
sudo systemctl restart agtsmith-node-agent
sudo systemctl status agtsmith-node-agent
```

The installer creates a dedicated system user and venv and installs the
hardened unit in `packaging/agtsmith-node-agent.service`. Direct venv execution
is also supported:

```bash
python3 -m venv .venv-node
.venv-node/bin/pip install 'httpx>=0.24,<1'
AGTSMITH_NODE_TOKEN="$(openssl rand -base64 32)" \
  .venv-node/bin/python scripts/inference_node_agent.py --config config/inference-node-agent.json
```

Auto log detection prefers `journalctl -u ollama.service`, then the configured
Docker container, then an explicitly configured local file. The service account
must have read permission for the chosen Ollama source.

## Windows installation

Run an elevated PowerShell prompt:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\install_inference_node_agent_windows.ps1
notepad "$env:ProgramData\AGENTSmith\inference-node-agent.json"
Restart-ScheduledTask -TaskName AGENTSmithNodeAgent
```

The installer creates an isolated venv and a SYSTEM startup task with restart
policy, so no terminal window must remain open. Auto detection uses
`nvidia-smi.exe` when installed and Ollama's local `server.log`/`app.log` when
present. CPU utilization uses the native `GetSystemTimes` API.

## Configuration and secrets

Copy `config/inference-node-agent.example.json` and set a stable,
operator-assigned node ID. Do not use a DHCP address as the ID. Environment
variables such as `AGTSMITH_NODE_TOKEN` override the JSON and are preferable
when a platform secret manager injects them.

The agent binds to `127.0.0.1` by default. A non-loopback bind is rejected unless
the bearer token has at least 24 characters. The controller stores tokens in
gitignored `config/inference_node_secrets.json` with mode `0600`; browser state
receives only `auth_configured: true/false`. Registry entries can instead use an
`env:VARIABLE_NAME` secret reference.

## TLS and firewall

For a remote agent, allow the controller to reach TCP 11435 (or the chosen
port) and Ollama TCP 11434. Restrict both ports to controller source addresses.
Set `tls.cert` and `tls.key` for native TLS, or place the loopback-bound agent
behind a TLS reverse proxy. The controller verifies certificates by default.
Bearer authentication is not a substitute for encrypted transport on an
untrusted network. The contract leaves room for future mTLS without changing
the snapshot schema.

## Providers and graceful degradation

- Ollama: local `/api/version`, `/api/tags`, and `/api/ps`.
- NVIDIA: `nvidia-smi`, including multiple devices and unsupported `N/A` values.
- CPU: Linux `/proc/stat`; Windows `GetSystemTimes`.
- Logs: Linux systemd, Docker, or local file; Windows Ollama file.
- AMD and other accelerators are not claimed as supported yet. They return no
  accelerator telemetry without making the node unhealthy.

CPU-only nodes are first-class. Optional telemetry can be offline while Ollama
continues servicing model calls.

## Freshness and polling

The controller tracks the agent's source timestamp and its own ingest time.
States are `Live` (≤5 seconds), `Delayed` (≤15 seconds), `Stale` (≤60 seconds),
`Offline`, and `Unavailable`. Actively viewed nodes poll around 1.5 seconds;
idle healthy nodes around 12 seconds. Failures use bounded exponential backoff,
and small jitter avoids synchronized spikes. The controller keeps at most one
upstream SSE source per node/filter and fans it out to local browsers.

## Security review

- **Attack surface:** four fixed GET endpoints only; every remote request is
  bearer-authenticated with constant-time comparison.
- **Secrets:** tokens are never returned by controller APIs, included in log
  messages, or stored in public examples.
- **SSE:** authorization is checked before response streaming; queues and replay
  are bounded.
- **Logs:** only the locally configured Ollama source is readable. Common bearer,
  API-key, token, JWT, and high-entropy secret patterns are redacted.
- **Subprocesses:** only fixed `nvidia-smi`, `journalctl`, and Docker argv built
  from local agent configuration are used. The controller cannot supply a
  command. There is no shell execution.
- **Paths:** no API accepts a file path. Any custom file is chosen only in local
  agent configuration; APIs return lines, not arbitrary files.
- **Denial of service:** tail/filter sizes, lines, snapshot timeouts, subscriber
  queues, local buffers, polling rates, and reconnect backoff are bounded.
- **Transport:** localhost is the default. Remote operators must use TLS or a
  TLS reverse proxy and firewall the port.

## Legacy compatibility

`OLLAMA_HOST` automatically appears as the default node until a registry is
saved. `OLLAMA_LOG_REMOTE_URL` and `OLLAMA_LOG_REMOTE_TOKEN` are recognized as a
legacy remote-agent endpoint. `remote_windows` remains a compatibility alias;
new code and UI use `remote_agent`/Inference Node terminology.
