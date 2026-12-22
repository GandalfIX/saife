---
name: mcp
description: Use the session's MCP servers through the host-side `mcp` sidecar at http://mcp.sandbox.invalid/. Those servers hold host credentials and are reachable only through the facade; covers listing the session's entries, the URL shape, the MCP headers, and the failure vocabulary.
metadata:
  opencode/slash: "true"
---

# MCP servers via the `mcp` sidecar

You are running inside a sandbox. MCP servers that need a host credential (Jira,
GitHub, an internal API) do not run here: a host-side plugin (the "mcp" sidecar)
hosts them outside the container and relays their MCP Streamable HTTP endpoints
through the session proxy. The credential is never in this session.

## 1. Which servers this session has

```powershell
curl.exe -s http://mcp.sandbox.invalid/servers     # {"servers":["jira","github"]}
```

- `/servers` is the only truthful list. The server set differs per session policy, so
  never assume a name: read it, and configure or call only the entries it names.
- A server is **not** listed here when the operator did not add it to this session's
  policy. There is no other way to reach it from the sandbox.

## 2. Address one server

```
http://mcp.sandbox.invalid/mcp/<entry>        e.g. http://mcp.sandbox.invalid/mcp/jira
```

That is a plain-HTTP MCP Streamable HTTP endpoint: `POST` only, one JSON-RPC message
per request.

```powershell
curl.exe -s -X POST http://mcp.sandbox.invalid/mcp/jira `
  -H "Content-Type: application/json" `
  -H "Accept: application/json, text/event-stream" `
  -H "MCP-Protocol-Version: 2026-07-28" `
  -H "Mcp-Method: tools/call" -H "Mcp-Name: create_issue" `
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_issue","arguments":{...},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}'
```

Or register it in your own MCP client configuration with the same URL (no headers
needed there — the client library sends them):

```json
{ "mcp": { "jira": { "type": "remote", "url": "http://mcp.sandbox.invalid/mcp/jira" } } }
```

Clients older than the 2026-07-28 revision initialize with `initialize` first; that is
answered the same way, so both kinds of client work against the same URL.

The real upstream host and its port are **not** reachable from here, by design:
loopback is closed and the server's own address is not yours to dial. Retrying the
real host only produces a policy denial.

## 3. What a refusal means

| you see | meaning |
|---|---|
| `404 facade_unknown_mount` | the session was started without `--plugin mcp`. |
| `404 mcp_unknown_server` | no entry with that name in this session's policy — check `/servers`. |
| `403 facade_requires_http` | you attempted HTTPS or CONNECT to the facade. Use plain HTTP. |
| `403 facade_token_missing` | the caller bypassed the session proxy. |
| `413 facade_body_too_large` or `413 mcp_body_too_large` | the request body is over 1 MiB; MCP cannot split one message. |
| `400 mcp_message_invalid` | the body is not a JSON-RPC message object with a `method`. |
| `400` with `HeaderMismatch` | a required MCP header was missing or does not match the body. |
| `503 mcp_busy` | the entry's concurrent-call limit is reached; retry later. |
| `503 mcp_server_unavailable` / `504 mcp_timeout` | the upstream server is not ready or took longer than its time budget. |
| `502 mcp_upstream_failed` | the upstream process ended or could not be reached. Only the operator can fix that. |
