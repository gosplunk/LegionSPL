# LegionSPL

[Version 2.0.0](docs/project/v2_0_0.md)

Ask a question in plain English, inspect the SPL, and compare the answer with the rows Splunk returned. LegionSPL coordinates local models through LangGraph and uses Splunk MCP for read-only investigations.

[Setup guide](docs/runbooks/initial_setup.md) · [First investigation](docs/first-investigation.md) · [Documentation site](https://gosplunk.github.io/LegionSPL/) · [Changes](CHANGELOG.md)

![LegionSPL investigation workspace before the first question](docs/images/current/investigation.png)

## Try a question

Replace `web` with an index your account can search.

> In index web, how many events did each sourcetype produce in the last 24 hours?

Check the index and time range in the generated search. Run the same SPL in Splunk with the same permissions and time bounds to verify the counts. If the question needs clarification, supply the missing scope before relying on the result.

Use **Ask Model** for a general question. Use the investigation workspace when you need evidence from Splunk.

## Start with Docker

Use a Linux host with Git, Make, Python 3, Docker Engine and Compose v2. For a connected investigation, have a reachable Ollama host with a model installed and a Splunk MCP connection with read-only permissions.

```bash
git clone https://github.com/gosplunk/LegionSPL.git
cd LegionSPL
export AGTSMITH_UID=$(id -u)
export AGTSMITH_GID=$(id -g)
make docker-deploy-up
```

Open [first-run setup](http://127.0.0.1:8787/setup/first-run) on the host and create the initial administrator. Keep the UI on a trusted network. See the [setup guide](docs/runbooks/initial_setup.md) for remote access, connection checks and persistence.

## Configure the investigation

In **Settings → Configuration**, start with **Connections**, assign the installed models in **Models**, then check **Environment** before asking about local data.

![Model configuration on a new installation](docs/images/current/models.png)

[View the sign-in screen](docs/images/current/login.png) · [View environment setup](docs/images/current/environment.png) · [Install the Splunk app](docs/runbooks/splunk_app_install.md)

## Source and compatibility

Version 2.0.0 builds on application revision `6c269154` and updates first-run health checks. Existing `AGTSMITH_` configuration names and the Splunk app identifier are retained for compatibility. Private workers, site credentials, training datasets and internal evaluation records are excluded. Research scripts that depend on those inputs require separate fixtures.
