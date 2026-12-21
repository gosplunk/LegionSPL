# LegionSPL investigation edition

This kit runs Splunk MCP Chat, Data Domains and the local inference settings. The site supplies a Linux Docker Engine with Compose v2, Python 3.9 or newer, a reachable Splunk MCP endpoint with a read-only credential and a local inference endpoint with its models already installed. Stage those prerequisites before disconnecting the site. Use the kit built for the Docker engine's CPU architecture.

## Install

1. Copy the entire release directory to the site. Compare the SHA-256 of `manifest.json` with the digest supplied through your trusted release channel. Keep the files together.
2. Run `python3 install.py`. This verifies the kit, loads the bundled image into Docker and starts the browser application on `http://127.0.0.1:8787/login`. The runtime uses Docker's local store. The default listener is available from the installation machine. For an existing private access gateway, set its origin to that listener. For a dedicated private LAN endpoint, specify the host's private interface address with `--bind`. Set `--port` if another application already owns 8787.
3. Set the initial administrator credentials in the browser. In **Configure**, enter the site's Splunk MCP URL and read-only credential and the local model connection, then save and validate. Use endpoint addresses reachable from inside a Docker container. For a service on the same machine, use the host's private network address.
4. In **Data Domains**, inspect the discovered sources and the build status. In **Splunk MCP Chat**, choose **Current Environment** and **LLM-Assisted**, then ask “Which indexes had events in the last hour?” Inspect the returned rows and executed search. Ask a second question using your own business vocabulary. In Data Domains, an operator can give a visible source or field a local name and retry the question. Independent Splunk searches over the same time window are the reference for counts and averages.

For another independent installation on the same test machine, use a new name and port, for example `python3 install.py --site training-room --port 18900`. Repeat the same installation command to restore or upgrade that site's service. Its configuration and investigation history use persistent named volumes. Back up both volumes before upgrading. A different site name creates independent state. The container restarts after Linux/Docker restarts.

## Verify the first investigation

1. Pick one discovered source and ask a question in the words an analyst uses, such as “What were the five most common event IDs in the last hour?” Record the exact earliest and latest times from the completed search. In Splunk, independently run the reference search over the same sources and times and compare the ordered values and counts. An empty result qualifies only when the source and search completed. For averages, check which record types were included, whether a reported zero is a legitimate measurement and how multiple readings per event are counted.
2. Choose another department's field or metric that the operator did not use during setup. Ask for it using the customer's own terminology. Inspect **Investigation evidence → Why these fields?** to see the local model's proposal, what Splunk could verify and unresolved alternatives.
3. If a site-specific name is unresolved, an operator can open its source in **Data Domains → Investigation mapping**, supply the plain-English alias for the field and enable the mapping. Repeat the original wording and a paraphrase. Verify the result against Splunk. Correct an incorrect mapping in the same screen and try again. A missing credential is repaired in **Configure**; a validation failure there should not be treated as a zero-event answer.

## Diagnosis

The installer reports incomplete media, unsupported architecture, unavailable Docker or a failed service start directly. Use the container ID printed by the installer with `docker logs CONTAINER_ID`. Inside the browser use **Configure** to check the Splunk credential, endpoint reachability, and model availability, then retry the affected operation. An empty result with a completed search, a missing permission and an unverified field appear separately in investigation evidence.

This edition packages the investigation application. Training workers, synthetic data generators, external model downloads and an existing site's settings are separate from this installation.
