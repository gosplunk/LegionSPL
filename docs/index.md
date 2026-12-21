# LegionSPL 2.0 documentation

[First investigation](first-investigation.md) · [Initial setup](runbooks/initial_setup.md)

![Investigation workspace](images/current/investigation.png)
**Local AI for Splunk** · *Multiple models. One investigation.*

Legion is a local AI assistant for Splunk that brings specialized models together through LangGraph. It turns natural-language questions into searches and understandable answers, combining models with complementary strengths into one coordinated investigation workflow.

The name Legion reflects multiple specialized models working together through LangGraph: planning, writing SPL, reviewing queries and evidence, and explaining results form one coordinated investigation.

Security-event triage and SOAR-driven response are roadmap capabilities. The current supported workflow provides guarded, read-only Splunk investigation; security review and case annotations do not establish an operational triage or automated response service.

Start with the [project README](https://github.com/gosplunk/LegionSPL/blob/main/README.md) or the guides below.

## Start Here

- **[Initial Setup Guide](runbooks/initial_setup.md)** — first-time Docker deploy, Splunk MCP, Ollama, Data Domains, first investigation
- [Documentation Overview](project_overview.md) — reading order by role
- [Version 2.0.2 and the five-model setup](project/v2_0_2.md)
- [Version 2.0.1 and expected models](project/v2_0_1.md)
- [Version 2.0.0 and upgrade steps](project/v2_0_0.md)
- [v1.5.3 Patch Notes](project/v1_5_3_delta.md) — documentation hosting fix and release notes

## Clone And Read Offline

```bash
git clone https://github.com/gosplunk/LegionSPL.git LegionSPL
cd LegionSPL
less docs/runbooks/initial_setup.md
```

Or open the root shortcut: `SETUP.md`
