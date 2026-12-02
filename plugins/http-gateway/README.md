# http-gateway — a credentialed HTTP sidecar

A **plugin sidecar** that relays declared HTTP requests to declared origins for a
sandboxed workload. The credential for each route lives host-side and never enters
the container: the workload asks for a URL under a route, and receives the
origin's bytes.

```
workload → http://web.sandbox.invalid/<route>/<path> → supervisor proxy
         → this sidecar (outside the container) → <origin>/<path> + credential
```

This is the `ssh-gateway` pattern applied to HTTP: the credential holder and the
network dial stay outside, the workload only names a route and a request.

## What it is not

It is **not** an API client. It does not know what a Jira issue is, it does not
parse JQL, and it does not shape responses. It is a credentialed forwarder with a
route table.

That has one consequence worth stating plainly: **the authority a caller gets is
the credential's authority**. A user-scoped Jira token lets the workload read
every issue that user can read. Narrow the *credential* at the provider — a
service account with `Browse projects` on the three projects you want, a scoped
API token with `read:jira-work` only — and the gateway's `path_deny` list stays
what it is: a mistake filter, not the security boundary. A path filter cannot
express "projects ABC and XYZ only"; the provider can, so let it.

## Install

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.saife\plugins" | Out-Null
Copy-Item -Recurse -Force plugins\http-gateway "$env:USERPROFILE\.saife\plugins\"
Copy-Item plugins\http-gateway\http-gateway.example.json "$env:USERPROFILE\.saife\http-gateway.json"
```

The routes file is read at session start from
`%USERPROFILE%\.saife\http-gateway.json` (override with the manifest's
`config.routes_file`). A missing or broken file means **zero routes**, never a
crash: `/status` reports `routes: 0` and every request answers `404
route_unknown`.

## Store a credential

The value is read from stdin, so it never lands in the process list or the shell
history. It is stored in Windows Credential Manager as `saife/http-gateway/<NAME>`.

```powershell
echo <your-token> | saife secret set http-gateway JIRA_API_TOKEN
saife secret list
```

A route whose credential is absent is **disabled**, not run unauthorized: its
requests answer `503 route_secret_missing`, and the sidecar logs the missing name
at startup. The namespace is the **plugin** name (`http-gateway`), not the mount,
which is why `saife secret set` names the plugin. The credential is read from
`SIDECAR_SECRET_<NAME>` when a manifest
declared it, else from Credential Manager.

## Route table

```json
{
  "routes": {
    "jira": {
      "origin": "https://acme.atlassian.net",
      "auth": { "type": "basic", "user": "saife-bot@acme.example", "secret": "JIRA_API_TOKEN" },
      "methods": ["GET", "POST"],
      "path_allow": ["/rest/api/3/"],
      "path_deny": ["/rest/api/3/user", "/rest/api/3/audit"],
      "timeout_s": 60
    }
  }
}
```

| field | meaning |
|---|---|
| `origin` | Scheme + host (+ port). No path, query, fragment or userinfo. `http` requires `"insecure": true` |
| `auth.type` | `none`, `bearer`, `basic` (needs `user`), `header` (needs `name`) |
| `auth.secret` | A secret **name**, uppercase (`JIRA_API_TOKEN`), never a value |
| `methods` | Subset of `GET HEAD POST PUT PATCH DELETE`; default `["GET"]` |
| `path_allow` | Prefixes that may be relayed. Empty = every path the methods allow |
| `path_deny` | Prefixes never relayed. **Wins over `path_allow`** |
| `timeout_s` | Connect/read timeout, 1–300, default 60 |

A route name is the first path segment the workload uses. `jira` is therefore
`http://web.sandbox.invalid/jira/rest/api/3/issue/ABC-1`.

## Use it

```powershell
saife run --profile developer --plugin http-gateway -- powershell

# inside the session:
curl.exe "http://web.sandbox.invalid/jira/rest/api/3/issue/ABC-1"
curl.exe -H "Content-Type: application/json" -d '{"body":"hi"}' `
  "http://web.sandbox.invalid/jira/rest/api/3/issue/ABC-1/comment"
```

Any tool that takes a base URL works: point it at
`http://web.sandbox.invalid/<route>` and it needs no credential of its own.

## Refusals

| status | body | when |
|---|---|---|
| 403 | `facade_token_missing` | the request did not come through the session proxy |
| 404 | `route_unknown` | no route with that name |
| 405 | `method_not_allowed` | the route does not list that method |
| 403 | `path_not_allowed` | outside `path_allow` or inside `path_deny` |
| 400 | `path_invalid` | `..`, `%2e%2e`, a backslash, a control byte |
| 413 | `request_body_too_large` | body above 1 MiB |
| 503 | `route_secret_missing` | the route's credential is not stored |
| 502 | `upstream_failed` | connect/TLS failure at the origin |

## Invariants

- The client's headers are **not** forwarded, with one exception: the supervisor
  relays `content-type`, `accept`, `accept-language`, `if-match`, `if-none-match`,
  `range`, `x-atlassian-token` and `user-agent`. `authorization`, `cookie`,
  `host`, `content-length` and `x-facade-token` can never arrive here from the
  workload.
- The route's credential is attached by this process, from the store — never from
  the request. A client `Authorization` field is replaced, not merged.
- Redirects are **not** followed. A `3xx` goes back to the workload, so the
  credential only ever reaches the origin it is registered for.
- One structured line per request on stderr: route, method, path, status, bytes.
  Never a credential, and the supervisor redacts known values from this log anyway.
- Bodies are bounded on both sides; responses are streamed, never buffered whole.

## Limits worth knowing

- **File uploads are out of scope.** The supervisor relays a body up to 1 MiB and
  frames it once; there is no streaming request path.
- **A redirect chain ends at the workload.** A service that answers `302` to
  another host needs that host as a second route, or the client must follow it
  itself (and then loses the credential, which is the point).
- **The token's reach is the route's reach.** See "What it is not".

## Tests

```powershell
python -m unittest discover -s plugins/http-gateway -p "test_*.py" -v
cargo test --bin saife plugin::sidecar::tests::the_http_gateway
```

The first covers the policy functions (route validation, path policy, route
selection, credential fields). The second starts the real sidecar against a real
loopback origin and asserts that the credential reaches the origin, that a denied
path is refused before any dial, and that the log does not contain the value.
