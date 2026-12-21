# Optional Splunk parser authentication

The native parser submits read-only `parse_only=true` requests to `/services/search/v2/parser`. It uses existing `SPLUNK_USER` with `SPLUNK_PASS` or `SPLUNK_PASSWORD`, or an explicitly configured `SPLUNK_REST_BEARER_TOKEN` from the private saved configuration. The saved token takes precedence over an exported value. No token is created automatically.

`SPLUNK_LAB_BEARER_TOKEN` remains exclusive to the MCP connection. MCP encrypted tokens cannot authenticate direct Splunk REST requests; they must not be reused for the parser. See [Splunk MCP authentication guidance](https://help.splunk.com/en/splunk-enterprise/mcp-server-for-splunk-platform/1.0/connecting-to-the-mcp-server-and-settings).

Without a direct REST credential, the parser reports unavailable with `SPL_PARSE_AUTH_MISSING` and `direct_rest_credentials_missing`; it does not claim syntax passed. Existing safety, analytical validation and authorized bounded search boundaries remain active. Parser requests respect the investigation deadline and cancellation, do not retry and do not follow redirects. Keep credentials in the gitignored private configuration, never in source or artifacts.
