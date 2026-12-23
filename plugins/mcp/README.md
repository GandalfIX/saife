# mcp — one bridge sidecar for many MCP servers

A **plugin sidecar** that hosts MCP (Model Context Protocol) servers on the host and
serves each one to a sandboxed workload as its own Streamable HTTP endpoint. It exists
so an agent inside the sandbox can use MCP servers that hold host credentials — or that
are themselves host-side processes — without the credential, the process or its local
port crossing into the container.

```
workload → POST http://mcp.sandbox.invalid/mcp/<entry> → supervisor proxy
         → this sidecar (outside the container) → upstream MCP server + credential
```

One plugin, many servers. Every server of a session is an **entry** in one policy
file; one sidecar process serves all of them; two sessions pick two policy files.

## What it is not

It is not an MCP server implementation and not an API client. It is a transport and
credential bridge: it speaks MCP Streamable HTTP to the workload and the upstream's own
transport (`stdio` child, or local Streamable HTTP) to the server, and it adds the
entry's credential to that upstream's environment. The authority a caller gets is the
credential's authority — narrow it at the provider.

## Install

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.saife\plugins" | Out-Null
Copy-Item -Recurse -Force plugins\mcp "$env:USERPROFILE\.saife\plugins\"
```

The policy file is read at session start from
`%USERPROFILE%\.saife\mcp\default.json` (the manifest's `config.policy_file`; override
per session with `--plugin-config mcp.policy_file=<path>`). A missing or broken policy
is **policy_unusable**: the sidecar refuses to start (exit 2) and the session is
refused, naming the resolved path and the first problem. It never serves a partial
server list.

## Policy file

```json
{
  "servers": {
    "jira-a": {
      "transport": "http",
      "command": ["uvx", "mcp-atlassian", "--port", "{port}"],
      "path": "/mcp",
      "credential": "TOKEN_A",
      "credential_env": "JIRA_TOKEN",
      "env": { "JIRA_USER": "a@acme.example" },
      "timeout_s": 120,
      "concurrent": 8
    },
    "github": {
      "transport": "stdio",
      "command": ["npx", "-y", "@modelcontextprotocol/server-github"],
      "credential": "SECRET_NAME",
      "credential_env": "GITHUB_PERSONAL_ACCESS_TOKEN"
    }
  }
}
```

| key | meaning |
|---|---|
| `transport` | `stdio` (the server is a child process of this sidecar) or `http` (a local Streamable HTTP server this sidecar starts). |
| `command` | argv for the upstream, run with the plugin directory as cwd, no shell. An `http` entry's `command` **must** contain the `{port}` placeholder; the sidecar picks a free loopback port per entry. |
| `path` | `http` only. The upstream's MCP endpoint path. Default `/mcp`. |
| `credential` | a secret **NAME**, never a value. The sidecar reads `saife/mcp/<NAME>` from Credential Manager (the supervisor's `SIDECAR_SECRET_<NAME>` still wins when set). |
| `credential_env` | the environment variable the upstream reads the credential from. Required with `credential`. |
| `env` | extra non-secret environment for the upstream. Must not set `credential_env`. |
| `timeout_s` | one call's time budget, 1..600, default 120. |
| `concurrent` | in-flight calls allowed on this entry, 1..16, default 8. |

The key set is closed. One unknown key, a bad name or an unstored credential refuses
the whole policy — a typo must not silently remove the other servers from the session.

## Credentials

```powershell
echo <token> | saife secret set mcp TOKEN_A
echo <token> | saife secret set mcp TOKEN_B
saife secret list
```

The namespace is the **plugin** name (`mcp`), not the mount or the entry. Each entry
names its own credential, so one session can host two entries of the same server with
two users (`jira-a`, `jira-b`): two processes, two tokens, two URLs. Credentials are
read once at start; a rotation needs a new session.

A child gets a minimal environment (an allowlist plus the entry's own `env`), never
this process's environment.

## Two sessions, different servers

```
saife run --plugin mcp --plugin-config mcp.policy_file=C:\me\.saife\mcp\acme-a.json -- <agent>
saife run --plugin mcp --plugin-config mcp.policy_file=C:\me\.saife\mcp\acme-b.json -- <agent>
```

Each session gets its own supervisor, sidecar, upstream children and loopback ports.
The same plugin install serves both. `/servers` answers with the entry names of the
session's policy and nothing else.

A repeated launch can carry `plugins: ["mcp"]` and
`plugin_config: { "mcp": { "policy_file": "<path>" } }` in the profile's `launch`
section instead (`docs/USER-GUIDE.md` §5.0a), so the session is
`saife run --profile <name>`. The profile must live in
`%USERPROFILE%\.saife\profiles\`; a `launch` section anywhere else is refused.

## Protocol

The HTTP face (plain HTTP/1.0 on `127.0.0.1:$SIDECAR_PORT`, reached only through the
facade):

```
GET  /status             200 {"ok":true,"mount":"mcp","entries":[...]} when every entry is ready;
                         503 {"ok":false,"entries":{"<name>":"starting"}} before that
GET  /servers            {"servers":[...]} — the session's entry names (names only)
POST /mcp/<entry>        one MCP Streamable HTTP message; the reply is application/json
```

Refusals are named in the body: `403 facade_token_missing` (caller bypassed the proxy),
`404 mcp_unknown_server` (entry not in this session's policy), `405 method_not_allowed`
(GET on an MCP endpoint), `413 mcp_body_too_large` (over 1 MiB — the supervisor's
`MAX_FACADE_BODY` already refuses it), `400 mcp_message_invalid`, `503 mcp_busy` (the
entry's `concurrent` permits are in use), `503 mcp_server_unavailable`, `504
mcp_timeout`, `502 mcp_upstream_failed`.

Protocol revisions: an upstream is **modern** (2026-07-28: per-request `_meta`
metadata, no handshake, `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` headers) or
**legacy** (2025-11-25 and earlier: `initialize` handshake, `Mcp-Session-Id`). The
sidecar detects the era at start — a `server/discover` probe on stdio; on HTTP a modern
probe inspected for a recognized modern error (`-32022`) — and performs the legacy
handshake itself, once. A legacy client's own `initialize` is answered from the stored
result; the upstream session is never opened twice. The reply to the workload is always
`application/json` (a valid Streamable HTTP answer); the sidecar relays an upstream's
`text/event-stream` reply as JSON too.

The sidecar forwards only the client's MCP metadata fields upstream
(`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Session-Id`, `Last-Event-ID`,
`Mcp-Param-*`); a legacy upstream gets the bridge's own session id and negotiated
version, never the client's. It never forwards `Authorization`, `Cookie`, `Host`,
`Content-Length`, `Transfer-Encoding` or `X-Facade-Token`.

A client that closes before the reply cancels its upstream request
(`notifications/cancelled`). Every call is logged as one JSON event
(`{"kind":"mcp","entry":...,"method":...,"name":...,"status":...,"ms":...}`) on
stderr — the sidecar log — and never a credential value. That log is the per-call
audit: the supervisor's facade leaf names the entry and the MCP method and tool, not
the arguments.

## Agent skill

`agents/opencode/SKILL.md` ships with the plugin. Copy it where the agent discovers
skills:

```powershell
Copy-Item -Recurse -Force plugins\mcp\agents\opencode `
  "$env:USERPROFILE\.config\opencode\skills\mcp"
```

The skill never names entries: the server list is per policy, so the agent reads
`GET http://mcp.sandbox.invalid/servers` at run time.
