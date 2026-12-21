# Legion Splunk App

**Local AI for Splunk** · *Multiple models. One investigation.*

Native Splunk shell for Legion, formerly A.G.E.N.T. Smith. Legion is a local AI assistant for Splunk that brings specialized models together through LangGraph. It turns natural-language questions into searches and understandable answers, combining models with complementary strengths into one coordinated investigation workflow. The name reflects these specialized models working together through LangGraph.

The investigation engine runs as a **sidecar** on `http://127.0.0.1:8787`; this app provides Splunk nav, RBAC, and an embedded investigate view. The URL is resolved by the user's browser. If Splunk Web and the sidecar are on different hosts, deploy an app-local `local/data/ui/views/investigate.xml` override with the browser-reachable sidecar URL. Keep the portable default view and internal app identity intact. Security-event triage and SOAR-driven response are roadmap capabilities.

The `agent_smith` installation directory, package identity, capability names, and existing commands remain compatible during the transition to Legion.

## Install (local)

```bash
make splunk-app-package
make splunk-app-install-local
```

For branding assets and dashboard XML, use the app installation/update endpoint and a fresh browser session first. Restart Splunk only if the platform explicitly requires it; coordinate that separately from a visual update. Do not install this native app into a Universal Forwarder.

Dev symlink:

```bash
make splunk-app-symlink-dev
sudo -u splunk /opt/splunk/bin/splunk restart
```

## Prerequisites

- Splunk Enterprise with `Splunk_MCP_Server` app
- Legion sidecar: `make docker-deploy-up`
- MCP bearer token in sidecar `config/ui.env` (not in this app's `default/`)

## Capabilities

- `agent_smith_use` — open investigate view
- `agent_smith_admin` — future setup/config REST endpoints

See [docs/runbooks/splunk_app_install.md](../docs/runbooks/splunk_app_install.md).

## Branding assets

Editable Legion vectors and the native view's CSS/JavaScript live in `agent_smith/appserver/static/`. Launcher icons and logo PNGs live in `agent_smith/static/` with Splunk's standard filenames. The favicon changes only on the Legion dashboard. Styles apply only inside `.legion-native`; Splunk's login, global navigation, and other apps retain their own branding.
