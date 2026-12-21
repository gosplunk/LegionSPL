# Health check

Start by checking the running instance. Rebuilding changes the deployment and can obscure the original symptom.

## Isolate the failing layer

1. Open `/login`. If unreachable, confirm the controller address and port, then inspect `make docker-deploy-logs` from the deployment checkout.
2. Open the alert bell. **Setup required** is expected before the first connection is configured. An unverified check cannot establish that the service is healthy.
3. In **Settings → Configuration → Connections**, check the model provider and Splunk separately. A listed model proves discovery. An authenticated MCP tool list proves discovery on the Splunk side. Neither proves that a particular search succeeds.
4. Under **Models**, compare assigned tags with installed tags on each provider. Under **Environment**, check the last successful Data Domains build and its coverage.
5. In `/mcp`, run a [known question](../first-investigation.md) and compare the executed SPL and result rows with Splunk. Match the account, time zone and bounds.

## Record a failure

Capture the application version, time, failing step, sanitized error, selected role and whether a search was dispatched. Remove tokens and event content before sharing. If the search ran but results differ, check scope and aggregation before treating it as a transport problem.
