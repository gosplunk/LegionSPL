# LegionSPL initial setup

Use this guide for a new source deployment. For an existing instance, [back up and upgrade](../project/v2_0_0.md). For disconnected sites with an architecture-matched kit, follow the [kit installer guide](https://github.com/gosplunk/LegionSPL/blob/main/packaging/customer/START_HERE.md). The source checkout does not include the model weights.

## Before you start

Use a Linux controller with Git, Python 3, Make, Docker Engine and Compose v2. Check the installation from the account that will run the deployment.

```bash
git --version
python3 --version
make --version
docker version
docker compose version
```

The controller needs a reachable inference provider with installed models, Splunk management access and an enabled Splunk MCP endpoint with a suitable bearer token. The model server can run on a different computer. The optional edge helper is unnecessary for a first investigation.

## Build and sign in

```bash
git clone https://github.com/gosplunk/LegionSPL.git
cd LegionSPL
export AGTSMITH_UID=$(id -u)
export AGTSMITH_GID=$(id -g)
make docker-deploy-up
```

For the exact Gemma 4 31B release, run `git checkout v2.0.2` before building. To reproduce the earlier release defaults, run `git checkout v2.0.0` before building. The standard target does not require local GPU access. Use `make docker-deploy-up-nvidia` only on a prepared NVIDIA host.

Open [first-run setup](http://127.0.0.1:8787/setup/first-run) on the controller. From a different computer use the controller’s trusted address instead of loopback. Create the first administrator, then sign in. A previously initialized configuration volume retains its users. Do not reset that volume to troubleshoot a login.

![Sign in](../images/current/login.png)

## Step 1. Connections

Open **Settings → Configuration → Connections**. On an empty installation the alert panel offers **Open Connections**. Enter your actual service addresses and save the settings.

| Service | Example | Verify |
| --- | --- | --- |
| Ollama | `http://MODEL_HOST:11434` | The installed tags are visible from the controller |
| Splunk management | `https://SPLUNK_HOST:8089` | The host and certificate match the intended deployment |
| Splunk MCP | `https://SPLUNK_HOST:8089/services/mcp` | Authenticated discovery succeeds with the intended account |

Use a credential limited to the investigation scope. Enter it in the connection form. Keep tokens out of commands, screenshots and tracked files. An HTTP response from the management port alone cannot verify MCP authentication or search rights.

If Ollama is on another machine, confirm its address is reachable from the application container. Loopback in the container points to the container. For the Ollama inventory, a read-only check from a host with the same network access is `curl -fsS http://MODEL_HOST:11434/api/tags`.

## Step 2. Models

Choose installed model tags for the roles you intend to use. Save and check the assignments again after reloading. Before adding more inference nodes, verify a single provider. See [model strategy](../model_strategy.md) and [inference nodes](inference_nodes.md).

![Role setup before connecting a provider](../images/current/models.png)

## Step 3. Environment

Verify Splunk Search in Connections. Open **Environment → Build Data Domains** and wait for a successful build. Inspect the accessible indexes, sourcetypes and fields. The default automatic refresh interval is one hour. A new schedule does not prove the previous build succeeded.

![Environment awaiting its first build](../images/current/environment.png)

For a local name such as “customer ID”, check its meaning on each source before adding a mapping. Follow [customer field knowledge](customer_domain_grounding.md) to test the choice.

## Verify the installation

Run the [first investigation](../first-investigation.md) on an accessible index. Inspect the time bounds and compare counts with Splunk under the same permissions. Ask Model is a separate path. It can answer general questions without querying Splunk.

## Manage the deployment

- **Settings → Configuration → Advanced** contains additional setup and diagnostics. **Settings → Users** is for administrators. **Settings → Synthetic Data** is a separate lab ingestion workflow.
- Docker stores settings in its configuration volume. Host development uses `config/ui.env`. Editing a host file does not update the container’s saved configuration.
- Use `make docker-deploy-logs` for startup issues. Use `make docker-deploy-down` to stop the deployment while preserving named volumes. Rebuild using `make docker-deploy-up`.
- For connection failures, follow the [health check](health_check.md) before changing models or rebuilding.
