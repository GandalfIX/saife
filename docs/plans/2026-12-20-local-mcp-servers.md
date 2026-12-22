# Local MCP servers: stdio inside the session, Streamable HTTP through the facade

**Goal:** a saife session can use both kinds of "local" MCP server: a stdio server the
agent starts as its child, and a local HTTP server (Streamable HTTP) that the operator
or the supervisor starts and that holds a credential. One session needs several MCP
servers at once, and two sessions need the same server type with different credentials
(user A on one Jira, user B on the same Jira). The session reaches the first kind as a
plain child process and the second kind only through the facade.

A first draft of this plan gave every MCP server its own plugin name (`mcp-<server>`).
That cannot host several servers in one session without several plugin directories, and
it makes "same server, other user" a second install. D-3, D-5 and D-6 replace it: one
plugin, many entries, one policy file per session.

## What MCP defines

The current revision, 2026-07-28, defines two standard transports; both carry JSON-RPC
2.0 messages.

- **stdio** — the client launches the server as a child process. Messages are
  newline-delimited JSON on stdin and stdout. stderr is the log. One client per server.
- **Streamable HTTP** — the server is an independent process with one MCP endpoint that
  accepts POST. Every JSON-RPC message is its own POST. The answer is `application/json`
  or a request-scoped SSE stream (`text/event-stream`). 2026-07-28 removed the GET
  stream and protocol sessions; each POST carries `MCP-Protocol-Version`, `Mcp-Method`,
  and for `tools/call` / `resources/read` / `prompts/get` also `Mcp-Name` (plus
  `Mcp-Param-<Name>` when the tool schema marks a parameter with `x-mcp-header`). A
  server rejects a header/body mismatch with `400` and `-32020 HeaderMismatch`. Clients
  from 2025-11-25 and older still send `initialize`, `Mcp-Session-Id`, a GET SSE stream
  and DELETE. HTTP+SSE (2024-11-05) is deprecated.

## Measured platform facts

- Under `mxc` (the default backend) a container cannot connect to `127.0.0.1` at all,
  its own listener included (WSAEACCES `10013`). An HTTP server inside the session is
  therefore not reachable by an MCP client in the same session, and a host loopback
  server is not reachable either. The facade is the only channel that works.
- Exception: `--backend appcontainer` with a non-blocked, elevated run registers an
  all-or-nothing loopback exemption (`src/net/loopback.rs`). Loopback works there, and
  plugins are refused on that backend (`plugin_unsupported_backend`). A session that
  needs the facade cannot use it.
- The session environment carries `HTTP_PROXY=http://sandbox:<run token>@127.0.0.1:<port>`
  (`saife-launch` re-injects the uppercase pair). An HTTP client that honors it reaches
  `<mount>.sandbox.invalid` through the proxy with no extra configuration.
- A facade relay forwards only the allow-listed client fields
  (`FACADE_FORWARDED_FIELDS`, eight API fields on `main`), caps the request body at
  `MAX_FACADE_BODY` (1 MiB), needs an exact or `path/*` declaration, and streams the
  response after its head. It builds the upstream request line itself
  (`<METHOD> <path> HTTP/1.0`, `Host`, `X-Facade-Token`).
- `main` already ships the pieces this plan relies on: `--plugin` is repeatable,
  `--plugin-config <plugin>.<key>=<value>` overrides one manifest `config` entry per
  session, a manifest `operations` path may end in `*` (prefix declaration, query
  forwarded), a plugin's policy file may name its credential and the sidecar reads it
  from Credential Manager under `saife/<plugin>/<NAME>` (the `gh-gateway` shape), and a
  mount is a separate manifest field from the plugin name.

---

## 1. Decisions

**D-1 — One question decides the shape: does the server hold a host credential?**
No → the server runs INSIDE the session as the agent's stdio child. No SAIFE change; it
inherits the file grants and the egress policy, and its network calls use the session
proxy with the session's own allow-list.
Yes → the server runs HOST-side and the session calls it only through the facade at
`http://mcp.sandbox.invalid/mcp/<entry>`.

**D-2 — An in-session HTTP MCP server is not a supported shape on `mxc`.** Do not add a
flag for it. The workload cannot reach any loopback listener, its own included. The one
supported way to give a session an HTTP MCP server is the facade (D-3).

**D-3 — One plugin named `mcp` hosts MANY MCP servers.** One installed plugin
(`%USERPROFILE%\.saife\plugins\mcp\`), manifest `name: mcp`, `mount: mcp`,
`operations: [{POST /mcp/*}, {GET /servers}]`. One sidecar process per session serves
every entry in its policy file. Each entry gets its own path:

```
http://mcp.sandbox.invalid/mcp/<entry>        one MCP endpoint per entry
GET http://mcp.sandbox.invalid/servers        {"servers": ["jira", "github"]} - names only
```

The manifest's single `POST /mcp/*` prefix declaration is the facade control; the policy
file is the entry list the sidecar enforces. An entry name is a lowercase label
(`[a-z0-9][a-z0-9-]{0,30}`); an unknown entry answers `404 mcp_unknown_server`, which is
the sidecar's answer, not the proxy's `404 facade_unknown_mount`. The sidecar checks
`X-Facade-Token` on every request. A third-party MCP server cannot check that token, so
the facade never relays to a server port directly.

One plugin name for all servers, not one name per server: a developer session needs
several servers at once, and a second plugin name per server multiplies directories,
manifests and credential namespaces for a thing that is one capability ("MCP tools").

**D-4 — Two upstream modes per entry, both host-side, both owned by the sidecar.**

| mode | the sidecar does | covers |
|---|---|---|
| `stdio` | spawns the stdio server as its child, owns stdin/stdout, serves Streamable HTTP at `/mcp/<entry>` | local stdio servers that need a host credential |
| `http` | starts the local HTTP MCP server on a random loopback port, waits for its MCP handshake, forwards `POST /mcp/<entry>` to it (allow-listed MCP headers + body) | started local HTTP servers |

All entries and their children live in the sidecar's one Job object (`KILL_ON_JOB_CLOSE`;
every child and grandchild adopted) and die with it. Attaching to a server the operator
started elsewhere is out of scope: no health gate, no teardown, and another local
process can bind the port first.

**D-5 — The policy file is the per-session server list, and every entry names its own
credential.** The manifest declares one config key, `policy_file`
(`%USERPROFILE%\.saife\mcp\default.json`), overridable per session with
`--plugin-config mcp.policy_file=<path>`. A policy holds a closed key set:

```json
{
  "servers": {
    "jira-a": {
      "transport": "http",
      "command": ["uvx", "mcp-atlassian", "--port", "{port}"],
      "credential": "TOKEN_A",
      "credential_env": "VAR_TOKEN",
      "env": { "JIRA_USER": "a@acme.example" },
      "timeout_s": 120
    },
    "github": {
      "transport": "stdio",
      "command": ["npx", "-y", "@modelcontextprotocol/server-github"],
      "credential": "SECRET_NAME",
      "credential_env": "VAR_NAME"
    }
  }
}
```

- `credential` is a secret NAME, never a value. The sidecar reads
  `saife/mcp/<NAME>` from Credential Manager itself (it already runs host-side as the
  user; `SIDECAR_PLUGIN` gives it the namespace) and sets only that entry's child
  environment. The supervisor's manifest-level `SIDECAR_SECRET_*` channel is not used:
  one manifest-level secret cannot serve N entries with different credentials.
- `transport: "http"` gets `{port}` substituted in `command`; the sidecar picks a free
  loopback port per entry, so two entries of the same server type never collide.
- Credentials are read at start. A rotation needs a new session; say so in the plugin
  README instead of re-reading per call.
- A bad entry (unknown key, missing credential, command that does not start) refuses
  the whole sidecar with a named reason (`policy_unusable`, exit 2, message names the
  resolved policy path and the entry). A partial MCP surface reads as "the tool is
  broken" and the operator would not learn why.

**D-6 — Different saife instances get different server sets from the same install.**
One plugin directory, one secret namespace `saife/mcp/`, one policy file per instance
(or per role):

```
saife secret set mcp SECRET_A
saife secret set mcp SECRET_B
saife secret set mcp THIRD_NAME

saife run --plugin mcp --plugin-config mcp.policy_file=C:\me\.saife\mcp\acme-a.json -- <agent>
saife run --plugin mcp --plugin-config mcp.policy_file=C:\me\.saife\mcp\acme-b.json -- <agent>
```

`acme-a.json` lists `jira-a` (with secret A) and `github`; `acme-b.json` lists `jira-b`
(secret B) only. The two sessions run at the same time with no shared state: each has
its own supervisor, its own sidecar, its own children on random ports, and its own view
of `/servers`. One session that needs the same Jira as two users lists both entries:
`jira-a` and `jira-b`, two processes, two tokens, two URLs. The policy file is
host-side; a session cannot read or write it.

**D-7 — The facade relay forwards the MCP request headers.** Add to the forwarded set:
`mcp-protocol-version`, `mcp-method`, `mcp-name`, `mcp-session-id`, `last-event-id`, and
the `mcp-param-*` prefix family (bounded by `MAX_FACADE_HEADER_BYTES`). `accept` and
`content-type` are already allowed. `authorization`, `cookie`, `host`, `content-length`,
`transfer-encoding` and `x-facade-token` stay refused. The field NAME travels in the
client's spelling, not lowercased: `Mcp-Param-<Name>` embeds a parameter name in the
field name, and a server that matches it exactly must still find it. The allow-list
match itself is case-insensitive.

**D-8 — The manifest declares `POST /mcp/*` only** (plus `GET /servers`). 2026-07-28
needs no GET and no DELETE on the MCP endpoint. Add `GET /mcp/*` (listen stream) and
`DELETE /mcp/*` only for a 2025-11-25-era client.

**D-9 — Health means every entry is ready.** `/status` answers `200` only after every
entry finished its upstream MCP handshake (2026-07-28 probe, else legacy `initialize`
plus `tools/list`); before that it answers `503` with entry names and states, and a
failing entry's reason goes to stderr (the startup line and the log tail the health gate
appends). `/status` carries no host paths, no commands, no credentials.

**D-10 — One stdio child per entry, multiplexed by JSON-RPC id.** Each POST carries
one JSON-RPC message; the sidecar maps the response back by `id` and lets several
requests to one entry be in flight. A notification (no `id`) is acknowledged `202` at
once. Closing the POST's SSE response stream sends `notifications/cancelled` to the
child. Per entry: an in-flight permit (default 8), `timeout_s`, and a reader task that
never buffers more than a per-reply cap.

**D-11 — The bridge negotiates the protocol revision with each upstream at start** and
presents the same revision to the agent, so a 2025-11-25-era stdio server and a
2026-07-28 server both work behind one `/mcp/<entry>` endpoint. A client of the other
era gets the upstream's answer (version negotiation), never a silent success.

**D-12 — The audit leaf records the entry and the MCP request metadata.** The facade
leaf's path is `/mcp/<entry>`; when present, `mcp_method` and `mcp_name` are added (the
supervisor reads the two headers, never the body). Every MCP call otherwise collapses to
one leaf per POST with mount, path and status only.

**D-13 — Limits are measured and stated.** Request body: 1 MiB (`413
facade_body_too_large`); MCP has no request chunking, so a tool call that carries file
content pays this cap. Responses stream with no cap. A long-lived `subscriptions/listen`
SSE stream holds one of the 128 connection permits for its lifetime. When the client
closes its side, the relay copy ends and the upstream connection closes (cancellation).

**D-14 — Agent discovery is one skill per plugin directory plus the live surface**
(the `plugin-sidecars` rule): URL template `http://mcp.sandbox.invalid/mcp/<entry>`,
`GET /servers` for this session's entry names, plain HTTP, `POST` only, the real upstream
is denied by design, and the failure vocabulary: `404 facade_unknown_mount` (session
started without `--plugin mcp`), `404 mcp_unknown_server` (entry not in this session's
policy), `403 facade_requires_http` (CONNECT), `502 facade_sidecar_unreachable`, `413
facade_body_too_large`, `400 HeaderMismatch` (a required MCP header did not arrive). The
skill never names entries or counts: they differ per policy.

---

## 2. Slices, each with the test that pins it

**S1 — Forward the MCP headers.** Extend `FACADE_FORWARDED_FIELDS` and the prefix
family. Test: a client head carrying `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`,
`Mcp-Param-Region`, `Mcp-Session-Id`, `Last-Event-ID`, `Accept`, `Authorization`,
`Cookie`, `X-Facade-Token` → the sidecar fixture receives the six allowed fields
(one occurrence each, original spelling of `Mcp-Param-Region`) and none of the three
refused ones. Second test: a `mcp-param-` field past the byte budget is dropped, not
truncated.

**S2 — Facade prefix for the MCP mount.** Manifest `operations: [{POST /mcp/*},
{GET /servers}]`. Test: `POST /mcp/jira` relays; `GET /mcp/jira` is `403
facade_operation_not_declared`; `POST /servers` and `POST /other` refused; `GET
/servers` relays.

**S3 — Policy loader, N entries, closed keys.** Tests: two entries with different
credentials and commands load; a typo key refuses with the path and the entry named;
an entry naming an unset secret refuses the start; zero entries refuses (`policy_unusable`,
exit 2). Assert the returned credential VALUE per entry, not only `problems == []`.

**S4 — `mcp-bridge`, `stdio` mode, two entries, one sidecar.** Fixture stdio MCP echo
servers A and B, each printing the env it inherited. Tests: `/status` 503 until both
handshakes finish, then 200 with the entry list; `POST /mcp/a` and `POST /mcp/b` return
the right server's answers; child A's env holds only credential A, child B only B; 8
concurrent POSTs to A all return by id; a notification answers 202; closing an SSE
request stream sends `notifications/cancelled`; stop → both children and grandchildren
gone and a connect to any port FAILS.

**S5 — `mcp-bridge`, `http` mode, two entries of the SAME server type.** Fixture
Streamable HTTP server; two entries with different env tokens and `{port}` in the
command. Test: both started on different ports, each answers with its own token; relay
`POST /mcp/<entry>` reaches the right one; a stop kills both trees.

**S6 — Per-session policy isolation.** Two `Sidecar::start` calls from the SAME plugin
directory with two policy files, run as two sessions: `/servers` of session A lists
`jira-a`, session B lists `jira-b`; B's token never reaches A's child; the audit roots
carry `PLUGIN_CONFIG` with the policy path.

**S7 — Session live leg (mxc, unelevated).** `saife run --plugin mcp --plugin-config
mcp.policy_file=... --block-net -- cmd /c curl.exe ...`: `POST
http://mcp.sandbox.invalid/mcp/a` → 200 with the JSON-RPC answer, `GET /servers` → the
entry list, while the direct upstream is 403. Pins that the facade costs no egress grant.

**S8 — In-session stdio leg, no SAIFE change.** Inside a `--block-net` session, a client
script spawns the fixture stdio server and completes `tools/list` and `tools/call`. Pins
that D-1's first branch needs nothing from the supervisor. A server fetched by `npx` on
first run needs registry egress or a pre-install in the workspace.

**S9 — Agent client leg.** opencode (`"type": "remote", "url":
"http://mcp.sandbox.invalid/mcp/a"`) or Claude Code (`"type": "http"`, same URL) inside
the session makes one real `tools/call` through the proxy, with two entries configured at
once. Measure first whether the agent's MCP HTTP client honors `HTTP_PROXY`; if it does
not, record that and add an in-session stdio shim (a stdio MCP server that POSTs to the
mount through the proxy) as a separate slice.

## 3. Measure before building S4

- A real SDK server (Python FastMCP over uvicorn, or Node) behind the relay's `HTTP/1.0`
  request line with `text/event-stream` responses: does it stream, and does it end the
  body correctly for the relay's close-delimited copy?
- Whether the 2026-07-28 `server/discover` probe and the legacy fallback both travel
  through `HTTP_PROXY` from an agent inside the session.
- One real stdio server of each era behind the bridge: a 2026-07-28 server (no
  handshake) and a 2025-11-25 server (`initialize` + `Mcp-Session-Id`).

## 4. What the first implementation changed

- **An `http` entry has a `path` key (default `/mcp`).** D-5's policy example omitted
  it; the upstream's endpoint path is a property of the server (FastMCP serves `/mcp`,
  others do not), so the entry names it.
- **The bridge answers the workload with `application/json` only and never opens an
  SSE response.** A JSON body is a valid Streamable HTTP answer to a request. S4's
  "closing an SSE request stream sends `notifications/cancelled`" is therefore pinned
  as: a client that closes its socket before the reply sends `notifications/cancelled`
  to the upstream (and a request past `timeout_s` does the same).
- **The legacy handshake is done once, by the bridge, at startup.** A legacy agent's
  own `initialize` is answered from the stored result and its
  `notifications/initialized` is acknowledged without forwarding, so the upstream
  session is opened exactly once. A legacy HTTP upstream gets the bridge's own
  `Mcp-Session-Id` and negotiated `MCP-Protocol-Version`; the client's values of both
  headers are not forwarded.
- **The supervisor's `SIDECAR_SECRET_<NAME>` still wins over Credential Manager** when
  it is set (the existing plugin convention); with `secrets: []` in the manifest it is
  unset in practice, and the policy's per-entry credential is the one read.
- **The manifest's health budget is 60 s**, not the 15 s the other plugins use:
  starting an `npx` upstream for the first time can take longer than 15 s.
- **An `Mcp-Param-*` field past the header byte budget stops the forwarding loop**, so
  every later field is dropped with it. "Dropped, not truncated" holds; the head order
  is what the relay keeps.
- **`GET /status` is reachable without the facade token** (the health gate polls it, as
  with the existing plugins); it carries entry names, states and nothing else.
- `GET /servers` answers sorted entry names only; the README and the shipped skill
  state the failure vocabulary and draw names from `/servers`, never from a list.
