# Local MCP servers: stdio inside the session, Streamable HTTP through the facade

**Goal:** a saife session can use both kinds of "local" MCP server: a stdio server the
agent starts as its child, and a local HTTP server (Streamable HTTP) that the operator
or the supervisor starts and that holds a credential. The session reaches the first as
a plain child process and the second only through the facade.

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

---

## 1. Decisions

**D-1 — One question decides the shape: does the server hold a host credential?**
No → the server runs INSIDE the session as the agent's stdio child. No SAIFE change; it
inherits the file grants and the egress policy, and its network calls use the session
proxy with the session's own allow-list.
Yes → the server runs HOST-side and the session calls it only through the facade at
`http://<mount>.sandbox.invalid/mcp`.

**D-2 — An in-session HTTP MCP server is not a supported shape on `mxc`.** Do not add a
flag for it. The workload cannot reach any loopback listener, its own included. The one
supported way to give a session an HTTP MCP server is the facade (D-3).

**D-3 — A host-side MCP server is a plugin sidecar with an MCP adapter** (`plugins/mcp-bridge/`,
one plugin name and mount per server: `mcp-<server>`, `operations: [{POST /mcp}]`). Two
upstream modes, both host-side:

| mode | the sidecar does | covers |
|---|---|---|
| `stdio` | spawns the stdio server as its child, owns stdin/stdout, serves Streamable HTTP on `SIDECAR_PORT` | local stdio servers that need a host credential |
| `http` | starts the local HTTP MCP server on a random loopback port, waits for health, forwards `POST /mcp` verbatim (allow-listed MCP headers + body) | started local HTTP servers |

In both modes the sidecar is the only listener the supervisor relays to, and it checks
`X-Facade-Token`. A third-party MCP server cannot check that token, so the facade must
never relay to its port directly. The server process lives in the sidecar's process tree
and dies with it. Attaching to a server the operator started elsewhere is out of scope:
no health gate, no teardown, and another local process can bind the port first.

**D-4 — The facade relay forwards the MCP request headers.** Add to the forwarded set:
`mcp-protocol-version`, `mcp-method`, `mcp-name`, `mcp-session-id`, `last-event-id`, and
the `mcp-param-*` prefix family (bounded by `MAX_FACADE_HEADER_BYTES`). `accept` and
`content-type` are already allowed. `authorization`, `cookie`, `host`, `content-length`,
`transfer-encoding` and `x-facade-token` stay refused. The field NAME travels in the
client's spelling, not lowercased: `Mcp-Param-<Name>` embeds a parameter name in the
field name, and a server that matches it exactly must still find it. The allow-list
match itself is case-insensitive.

**D-5 — The manifest declares `POST /mcp` only.** 2026-07-28 needs no GET and no DELETE.
A plugin for a 2025-11-25-era client adds `GET /mcp` (listen stream) and `DELETE /mcp`.

**D-6 — The audit leaf records `mcp_method` and `mcp_name`** when the two headers are
present. The supervisor reads the request metadata headers, never the body. Every MCP
call otherwise collapses to one leaf per POST with mount, path and status only.

**D-7 — Limits are measured and stated.** Request body: 1 MiB (`413
facade_body_too_large`); MCP has no request chunking, so a tool call that carries file
content pays this cap. Responses stream with no cap. A long-lived `subscriptions/listen`
SSE stream holds one of the 128 connection permits for its lifetime. When the client
closes its side, the relay copy ends and the upstream connection closes (cancellation).

**D-8 — Agent discovery is one skill per plugin directory** (the `plugin-sidecars`
rule): URL shape, plain HTTP, the declared method and path, the real upstream is denied
by design, and the failure vocabulary: `404 facade_unknown_mount` (session started
without `--plugin`), `403 facade_requires_http` (CONNECT), `502
facade_sidecar_unreachable`, `413 facade_body_too_large`, `400 HeaderMismatch` (a
required MCP header did not arrive).

---

## 2. Slices, each with the test that pins it

**S1 — Forward the MCP headers.** Extend `FACADE_FORWARDED_FIELDS` and the prefix
family. Test: a client head carrying `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`,
`Mcp-Param-Region`, `Mcp-Session-Id`, `Last-Event-ID`, `Accept`, `Authorization`,
`Cookie`, `X-Facade-Token` → the sidecar fixture receives the six allowed fields
(one occurrence each, original spelling of `Mcp-Param-Region`) and none of the three
refused ones. Second test: a `mcp-param-` field past the byte budget is dropped, not
truncated.

**S2 — `mcp-bridge`, `stdio` mode.** Fixture stdio MCP server (newline JSON-RPC echo).
Test: spawn through the real `Sidecar::start`, POST `initialize`-era `tools/list`, then
a 2026-07-28 `tools/call` with the three metadata headers → JSON-RPC response relayed
byte-for-byte; a missing header answers `400` from the bridge (not `502`). Follow the
three-step verification of `plugin-sidecars.md`.

**S3 — `mcp-bridge`, `http` mode.** Fixture Streamable HTTP server. Test: start, health
gate, relay `POST /mcp` with headers and body, assert body equality; stop → the child
tree is gone and a connect to its port FAILS.

**S4 — Session live leg (mxc, unelevated).** `saife run --plugin mcp-fixture --block-net
-- cmd /c curl.exe ...` POST to `http://mcp-fixture.sandbox.invalid/mcp` → 200 with the
JSON-RPC answer, while the direct upstream is 403. Pins that the facade costs no egress
grant.

**S5 — In-session stdio leg, no SAIFE change.** Inside a `--block-net` session, a client
script spawns the fixture stdio server and completes `tools/list` and `tools/call`. Pins
that D-1's first branch needs nothing from the supervisor. A server fetched by `npx` on
first run needs registry egress or a pre-install in the workspace.

**S6 — Agent client leg.** opencode (`"type": "remote", "url":
"http://mcp-fixture.sandbox.invalid/mcp"`) or Claude Code (`"type": "http"`, same URL)
inside the session makes one real `tools/call` through the proxy. Measure first whether
the agent's MCP HTTP client honors `HTTP_PROXY`; if it does not, record that and add an
in-session stdio shim (a stdio MCP server that POSTs to the mount through the proxy) as
a separate slice.

## 3. Measure before building S2

- A real SDK server (Python uvloop/FastMCP or Node) behind the relay's `HTTP/1.0`
  request line, with `text/event-stream` responses: does it stream, and does it end the
  body correctly for the relay's close-delimited copy?
- Whether the 2026-07-28 `server/discover` probe and the legacy fallback both travel
  through `HTTP_PROXY` from an agent inside the session.
