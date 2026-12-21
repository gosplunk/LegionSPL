# Install the Splunk companion

The Splunk app is **Legion Cases**, directory `agent_smith`. Its version is independent of the LegionSPL controller. The packaged app declares **1.1.10** in this checkout. The Makefile defaults to 1.1.1 and the packager rejects mismatches, so pass the app version explicitly.

## Build and inspect

From the repository root on the build machine:

```bash
make splunk-app-package SPLUNK_APP_VERSION=1.1.10
tar -tzf dist/agent_smith-1.1.10.tgz | head
```

The package records the source commit and a file manifest. Its build metadata targets Splunk Enterprise 10.0.1 on Linux x86_64 with CPython 3.9. A successful package build does not establish compatibility with another platform.

## Install and verify

On an authorized local Splunk host, back up any existing installation and schedule a restart. The local target uses the splunk account and the configured Splunk home.

```bash
make splunk-app-install-local SPLUNK_APP_VERSION=1.1.10
```

Restart Splunk during the maintenance window. In Splunk Web, open **Legion Cases**. The default view is Cases. Select **Investigate** for the console launcher.

The supplied view points to `http://127.0.0.1:8787/` in the browser. For a remote controller, verify the actual destination before relying on the embedded view. When embedding is blocked, open the trusted controller URL directly. Configure Splunk MCP through the controller’s **Settings → Configuration → Connections**. Keep credentials out of the app package.
