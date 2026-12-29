# OpenCode + Elastic Agent Builder MCP

This document describes how OpenCode integrates with the Elastic Agent Builder MCP server for read-only access to Elastic Security telemetry and detection rules.

## Architecture

```
OpenCode (Ubuntu VM)  -->  Elastic Agent Builder MCP server
                           {KIBANA_URL}/api/agent_builder/mcp
                           Streamable HTTP
                           Authorization: ApiKey <key>
```

- OpenCode runs on the Ubuntu VM and connects to Elastic Agent Builder over Streamable HTTP.
- The MCP endpoint is `{KIBANA_URL}/api/agent_builder/mcp`.
- Authentication uses the `Authorization: ApiKey <key>` header.
- The `elastic` server is configured under `mcp.servers` in `opencode.json`, using `{env:ELASTIC_KIBANA_URL}` and `{env:ELASTIC_API_KEY}` substitutions so no credentials are stored in the repository.

## Local environment variables

OpenCode reads two environment variables:

| Variable | Purpose |
|---|---|
| `ELASTIC_KIBANA_URL` | Base URL of the Elastic/Kibana deployment (no trailing slash) |
| `ELASTIC_API_KEY` | Elastic API key with the privileges listed below |

Store them outside the repository in `~/.config/opencode/elastic.env` with restrictive permissions, then source that file from `~/.bashrc`:

```bash
mkdir -p ~/.config/opencode
chmod 700 ~/.config/opencode
cat > ~/.config/opencode/elastic.env <<'EOF'
export ELASTIC_KIBANA_URL="<your-kibana-url>"
export ELASTIC_API_KEY="<your-api-key>"
EOF
chmod 600 ~/.config/opencode/elastic.env
```

Add this line to `~/.bashrc` (or restart your shell after adding it):

```bash
[ -f "$HOME/.config/opencode/elastic.env" ] && source "$HOME/.config/opencode/elastic.env"
```

Never commit `elastic.env`, the Kibana URL, or the API key. `opencode.json` only references the variable names.

## Required API key privileges

The API key must be restricted to the privileges needed for read-only Agent Builder use:

- Kibana application privileges: `feature_agentBuilder.read` and `feature_actions.read`
- Cluster privilege: `monitor_inference`
- Index privileges on the required indices (for example `logs-*` and `.alerts-security.alerts-*`): `read` and `view_index_metadata`

Example role descriptor JSON:

```json
{
  "cluster": ["monitor_inference"],
  "indices": [
    {
      "names": ["logs-*", ".alerts-security.alerts-*"],
      "privileges": ["read", "view_index_metadata"]
    }
  ],
  "applications": [
    {
      "application": "kibana-.kibana",
      "privileges": ["feature_agentBuilder.read", "feature_actions.read"],
      "resources": ["space:default"]
    }
  ]
}
```

Create the role and API key from Kibana or the Elasticsearch API, then place the key value only in `~/.config/opencode/elastic.env`.

## Tools exposed by Agent Builder

The Agent Builder MCP server exposes tools including:

- `platform.core.execute_esql` — run read-only ES|QL queries
- `platform.core.search` — search Elasticsearch indices
- `platform.core.list_indices` — list available indices
- `platform.core.get_index_mapping` — inspect index mappings
- `security.alerts` — retrieve Elastic Security alerts

Use these for read-only querying and validation of telemetry and detection rules.

## Verification

1. Confirm the MCP endpoint responds using the API key header (without echoing the key):

   ```bash
   curl -sS -H "Authorization: ApiKey ${ELASTIC_API_KEY}" \
     "${ELASTIC_KIBANA_URL}/api/agent_builder/tools"
   ```

   A successful response lists the available Agent Builder tools.

2. Verify OpenCode sees the MCP server:

   ```bash
   opencode mcp list
   ```

   The `elastic` server should be listed.

3. Run a read-only agent prompt, for example:

   ```text
   Use the elastic MCP tools to list the available indices, inspect the mapping
   for logs-windows.sysmon_operational-*, and run a read-only ES|QL query to
   count events from the last 24 hours by host.name. Do not modify any data.
   ```

## Troubleshooting

- **401 Unauthorized:** the API key is wrong, malformed, or incorrectly encoded. Regenerate or verify the `ApiKey` value and confirm `ELASTIC_API_KEY` is exported in the shell running OpenCode.
- **403 Forbidden:** the API key lacks required privileges, most commonly `feature_agentBuilder.read`. Check the role descriptor and application privileges.
- **404 Not Found:** Agent Builder is unavailable on this deployment, or the URL is wrong. Confirm the deployment supports Agent Builder and that `ELASTIC_KIBANA_URL` has no trailing slash or path errors.
- **Remote connection fails:** optionally add `"protocol": "legacy"` to the `elastic` MCP server entry in `opencode.json` to fall back to the legacy MCP protocol.
- **`Invalid MCP server URL: /api/agent_builder/mcp` or empty env substitution:** this usually means an older `opencode serve` process was started before `ELASTIC_KIBANA_URL`/`ELASTIC_API_KEY` were exported. Restart OpenCode processes, source the env file, and confirm `opencode mcp list` shows `elastic` connected.
- **Never paste secrets in chat, issues, commits, or logs.** Refer to `ELASTIC_KIBANA_URL` and `ELASTIC_API_KEY` by name only.
