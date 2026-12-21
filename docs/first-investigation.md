# Your first investigation

Complete [initial setup](runbooks/initial_setup.md) and sign in with the account you created.

![Sign in to LegionSPL](images/current/login.png)

## Check the connections

Open **Settings → Configuration → Connections**. Check Ollama and the Splunk connections from the application host. If Ollama runs on another computer, use an address reachable from the deployment container. Inside a container, localhost refers to the container itself.

## Assign a writer

Under **Models**, choose an installed model for the SPL Writer role. Review the other assignments before saving. A model can answer general questions without access to Splunk, so a successful model response alone cannot verify the search connection.

![Model roles on a clean installation](images/current/models.png)

## Confirm the environment

Open **Environment** and check which indexes and sourcetypes the configured account can see. Refresh after changing access. Use a visible index for your first search.

![Environment before connecting a Splunk site](images/current/environment.png)

## Compare the evidence

![Empty investigation workspace](images/current/investigation.png)

Ask “In index web, how many events did each sourcetype produce yesterday?” Substitute a visible index. Check the calendar day, time zone and grouping field in the search. Compare with this reference in Splunk using the same role and index.

```spl
index=web earliest=-1d@d latest=@d
| stats count by sourcetype
| sort - count
```

Compare counts by sourcetype even if row order differs. If the answer is empty, check access and data availability for that day before concluding that no events occurred. If results differ, compare time bounds, filters and the executed SPL first.
