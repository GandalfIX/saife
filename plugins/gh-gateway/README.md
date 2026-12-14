# gh-gateway — run `gh` without giving the sandbox its token

A **plugin sidecar** that runs declared `gh` verbs for a sandboxed workload. The
token lives host-side and never enters the container: the workload talks plain
HTTP to the facade mount `http://gh.sandbox.invalid/` and receives the command's
bytes.

```
workload → http://gh.sandbox.invalid/exec → supervisor proxy
         → this sidecar (outside the container) → gh.exe → api.github.com
```

This is the `ssh-gateway` pattern applied to the GitHub CLI: the credential
holder and the network dial stay outside, the workload only names a verb.

## Why `gh` cannot be pointed at the facade

`gh` speaks HTTPS only. Give it a hostname — including `GH_HOST` with a port — and
it opens a TLS session; there is no plain-HTTP switch. The facade is plain HTTP
and refuses `CONNECT <mount>.sandbox.invalid:443` (`facade_requires_http`), so the
binary in the sandbox cannot use it. The alternatives were:

* make the proxy terminate TLS for `api.github.com` (a per-session CA in every
  tool's trust store, and a parser of hostile TLS at scale) — rejected;
* hand the sandbox a token (`GH_TOKEN`) — the workload can print it, so the
  credential is inside the container — rejected for this goal;
* run `gh` where the token already is, and expose declared verbs — **this** .

## What it is not

It is **not** a GitHub API client and it does not know what a pull request is. It
is a declared-verb runner: the workload names a verb from the policy file and
gets stdout.

That has one consequence worth stating plainly: **the authority a caller gets is
the token's authority**, and one step further, the policy is a *mistake filter,
not the security boundary*. Narrow the token at GitHub — a fine-grained PAT or a
GitHub App installation token with the least permissions that do the job — and
the verb list stays what it is: a way to keep an agent away from `repo delete`.

## Install

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.saife\plugins" | Out-Null
Copy-Item -Recurse -Force plugins\gh-gateway "$env:USERPROFILE\.saife\plugins\"
Copy-Item plugins\gh-gateway\gh-gateway.example.json "$env:USERPROFILE\.saife\gh-gateway.json"
```

`gh.exe` must exist on the host — the GitHub CLI installer (`%ProgramFiles%\GitHub
CLI\gh.exe`) or any `gh` on `PATH`. The sidecar resolves it **once at startup**
and refuses to serve with `gh_executable_not_found` when nothing resolves,
instead of spawning a bare name a file in the plugin directory could shadow.

The policy file is read at session start from `%USERPROFILE%\.saife\gh-gateway.json`
— the manifest's `config.policy_file` names it, and
`--plugin-config gh-gateway.policy_file=<another>` picks a different one for one
session. **The named file and no other**: a copy sitting inside the plugin
directory is never read, and the sidecar's startup line names the file it did
read. Unknown keys are refused, like the manifest's `deny_unknown_fields`, so a
typo (`aegs` for `args`) is an error rather than a setting that silently does
nothing.

A session picks its policy on the command line, so one install serves several
repositories (see *One plugin, two sessions* below):

```powershell
saife run --plugin gh-gateway -- <workload>
saife run --plugin gh-gateway --plugin-config gh-gateway.policy_file=%USERPROFILE%\.saife\gh-acme.json -- <workload>
```

A policy that yields no usable verb — missing file, bad JSON, one invalid entry —
**refuses the session**: the plugin never becomes healthy, `saife run` exits with
a line naming the plugin, and the sidecar's log carries `policy_unusable` with the
path and the first problem. A healthy sidecar that answers `403` to every call
would leave the workload guessing, which is the failure this project exists to
prevent.

## Store the token

The value is read from stdin, so it never lands in the process list or the shell
history. It is stored in Windows Credential Manager as
`saife/gh-gateway/GITHUB_TOKEN` and reaches the sidecar as
`SIDECAR_SECRET_GITHUB_TOKEN`.

```powershell
echo <your-token> | saife secret set gh-gateway GITHUB_TOKEN
saife secret list
```

The namespace is the **plugin** name (`gh-gateway`), not the mount (`gh`). The
manifest declares `GITHUB_TOKEN` as an optional default: a policy may name a
different secret (`"credential": "ACME_TOKEN"`), which the sidecar reads from the
same namespace. A session whose resolved credential has no value refuses to start
(`credential_missing`), instead of serving calls that cannot work.

The child `gh` process gets a **plugin-private `GH_CONFIG_DIR`**
(`%LOCALAPPDATA%\saife\gh-gateway\ghconfig`), so your own `gh auth login` state
never authorises a sandbox call: the only authentication in the call is the
stored token.

## Policy file

```json
{
  "verbs": ["pr list", "pr view", "issue list", "api"],
  "repos": ["acme/app"],
  "credential": "GITHUB_TOKEN",
  "workspace": "%USERPROFILE%\\projekte\\acme-app",
  "max_output_mb": 8,
  "timeout_s": 120,
  "concurrent": 4,
  "host": null
}
```

| field | meaning |
|---|---|
| `verbs` | The complete set of allowed subcommand paths, e.g. `"pr list"`. One to three lowercase words. A call names one exactly; there is no prefix match and no `"*"`. |
| `repos` | Allow-list of `owner/name`. When non-empty, every call must name one of these, and `--repo`/`-R`/`--repo=…` in `args` is refused so a call cannot move to another repository. |
| `credential` | The secret NAME this policy uses, up to 64 uppercase letters, digits and `_`. Absent means `GITHUB_TOKEN`. Resolved as `SIDECAR_SECRET_<NAME>`, then `saife/<plugin>/<NAME>` in Credential Manager. |
| `workspace` | Working directory for `gh`. Paths the child is given resolve here. Missing directory means the plugin directory, with a warning. |
| `max_output_mb` | Cap on stdout, 1–64, default 8. The child is **killed** at the cap; the cap bounds the sidecar's memory, not just the reply. |
| `timeout_s` | Per-call budget, 1–600, default 120. |
| `concurrent` | In-flight calls, 1–16, default 4. Over-cap is a named `503`, never a queue. |
| `host` | `GH_HOST` for GitHub Enterprise Server. Absent means `github.com`. |

Those keys are the whole set; anything else is refused. There are no default
arguments: `args` belongs to the call, so one policy serves `pr list --limit 20`
and `pr view 60 --json reviews` without baking either into the file.

The policy is accepted **whole or not at all**. One invalid entry refuses every
verb, because partial acceptance is how an operator declares twelve verbs, gets
three, and never learns which nine a typo removed.

## Calling it

```
POST http://gh.sandbox.invalid/exec
Content-Type: application/json

{"verb": "pr list", "repo": "acme/app",
 "args": ["--state", "open", "--limit", "20"],
 "stdin": ""}
```

* `verb` — a declared subcommand path; `"pr list"` becomes `gh pr list`.
* `repo` — optional while `repos` is empty; `--repo <name>` is added to the argv.
* `args` — an **array**, one element per argv element. Never a string: there is no
  quoting to get wrong, and a token cannot become two arguments.
* `stdin` — text handed to the command's stdin, at most 1 MiB. The relay caps the
  whole request at 1 MiB, so stdin is a control plane: a body for `--body-file -`,
  never a file upload.

Answers: `200` with stdout; `502` with `gh`'s stderr (`credential_rejected` when
GitHub refused the token, `gh_failed` for any other non-zero exit, `output_cap`,
`client_gone`, `gh_not_found`); `403` for an undeclared verb, repo or target
override; `400` for a malformed verb, argument or frame; `503` for
`credential_missing` or `sidecar_busy`; `401` for a caller that bypassed the proxy.

Examples:

```
# read
curl.exe -s -X POST http://gh.sandbox.invalid/exec -H "content-type: application/json" ^
  -d '{"verb":"pr list","repo":"acme/app","args":["--state","open","--json","number,title"]}'

# raw REST: gh api takes the path WITHOUT a leading slash
curl.exe -s -X POST http://gh.sandbox.invalid/exec -H "content-type: application/json" ^
  -d '{"verb":"api","args":["repos/acme/app/pulls"]}'

# a body from stdin
curl.exe -s -X POST http://gh.sandbox.invalid/exec -H "content-type: application/json" ^
  -d '{"verb":"pr create","repo":"acme/app","args":["--title","fix","--body-file","-"],"stdin":"why"}'
```

## Rules a call must satisfy

* A verb that is not in `verbs` is refused **before any process is spawned**.
* Every argument token is one argv element, matched against
  `[A-Za-z0-9@._,:=/+*-]{1,200}`. A space inside an argument is impossible by
  design — send free text as `stdin`, or put the fixed text in the policy.
* An absolute path (`C:\…`, `\\server\…`, `/…`) and a `..` segment are refused.
  `gh api` therefore takes `repos/owner/name`, not `/repos/owner/name`.
* `--repo`, `-R`, `--repo=…`, `--hostname` and `-H` are refused: they would move
  the call to another repository or host with the same token.
* A refused call costs zero processes and still leaves one audit record.

**`api` is the escape hatch, and it steps around `repos`.** `gh api` takes a path,
not a repository, so the allow-list cannot bound it: `api` with
`repos/other/private/issues` reads that repository if the token may. Two
consequences, both enforced: `api` is exempt from `repo_required` (the list cannot
apply to it), and sending a `repo` field with `api` is a `400 api_takes_no_repo`
because `gh api` has no `--repo` flag. Declare `api` only when the token itself is
narrow (the provider's scope is then the boundary), or leave it out and declare
the concrete verbs the agent actually needs.

## Audit

The facade writes one leaf per relayed call, but it carries the mount and the
path only — no verb, no repository, no exit code. This sidecar therefore writes
its own record to stderr (the supervisor's `sidecar-logs`), one line per call:

```
sidecar-audit: {"op":"EXEC","mount":"gh","verb":"pr list","repo":"acme/app",
                "args_count":4,"args_sha256":"…","stdin_bytes":0,
                "status":200,"outcome":"ok","exit":0,"output_bytes":812,"duration_ms":940}
```

Arguments travel as a digest: a reviewer correlates calls, and the log never
becomes a copy of what the agent read or wrote. The token never appears in the
log, in an error body, or in `/status`.

## One plugin, two sessions, two repositories

The plugin is installed once. A session picks its policy on the command line:

```powershell
saife run --plugin gh-gateway --plugin-config gh-gateway.policy_file=%USERPROFILE%\.saife\gh-acme.json  -- <agent>
saife run --plugin gh-gateway --plugin-config gh-gateway.policy_file=%USERPROFILE%\.saife\gh-other.json -- <agent>
```

- **The mount stays `gh`**, so the agent skill, the call shape and the audit leaf
  are unchanged; the agent reads its repository from `/verbs`.
- **`--plugin-config <plugin>.<key>=<value>`** (repeatable) sets one `config` entry
  of one plugin for one session. The manifest is the allow-list: a key it does not
  declare is refused (`plugin_config_key_undeclared`), so the flag cannot introduce
  configuration that never shipped. A malformed pair, a plugin this session does
  not load, or the same key twice are refused by name as well, before any sidecar
  spawns. Every applied override is printed and written to the audit log.
- Nothing is discovered: the session runs with the file the operator named, and
  the sidecar's startup line prints the path it read.

### A policy may name its own credential

The manifest declares `GITHUB_TOKEN` as a **default**; a policy can name another
stored secret:

```json
{"verbs": ["pr list", "pr view", "pr review"], "repos": ["acme/app"], "credential": "ACME_TOKEN"}
```

Resolution order, for whichever name applies: the supervisor's
`SIDECAR_SECRET_<NAME>` (set when the manifest declares that name and it is
stored), then Credential Manager directly at `saife/<plugin>/<NAME>`. The sidecar
reads the store itself so one plugin directory can serve policies with different
tokens:

```powershell
echo <token-for-acme>  | saife secret set gh-gateway ACME_TOKEN
echo <token-for-other> | saife secret set gh-gateway OTHER_TOKEN
```

A session with no resolvable credential refuses to start (`credential_missing`,
naming the secret and the command), rather than serving calls that cannot work.

### The isolation is only as strong as the token

`repos` stops a verb from naming another repository, but `api` takes a path and
steps around the list — by design, and it is exempt from `repo_required` for that
reason. So the real bound is the token: give each policy a fine-grained token
scoped to that one repository, and the policy file stays a mistake filter.

## Limits

* **Request body: 1 MiB** (`MAX_FACADE_BODY`, enforced before the sidecar is
  reached). `stdin` travels inside that budget, so it is a control plane — a body
  for `--body-file -`, never a file upload. Past the cap the relay answers `413`.
* **`git` is out of scope.** `git push`, `git fetch` and `gh pr checkout` are not
  `gh` verbs and would spawn a second binary with a different credential channel
  (`credential.helper`). Use the `http-gateway` route to `https://github.com` for
  git over the facade, or a separate `git` sidecar.
* **No interactive verbs.** `GH_PROMPT_DISABLED=1`: `gh auth login` and anything
  that wants a terminal fails fast instead of hanging a call.
* **One credential per session.** A policy names one secret (`credential`), so a
  session holds one token. Two repositories that need two tokens is two
  sessions — the same plugin, two policy files, two `--plugin-config` values.
* **No `*` verb.** A wildcard would be login-shell equivalence for the token.

## Verify it in three steps

1. **Sidecar alone, before any session.** From the plugin directory, with
   `SIDECAR_PORT`, `SIDECAR_FACADE_TOKEN` and `SIDECAR_SECRET_GITHUB_TOKEN` set:

   ```
   curl.exe -s http://127.0.0.1:%SIDECAR_PORT%/status
   curl.exe -s -H "X-Facade-Token: %SIDECAR_FACADE_TOKEN%" http://127.0.0.1:%SIDECAR_PORT%/verbs
   curl.exe -s -X POST -H "X-Facade-Token: %SIDECAR_FACADE_TOKEN%" -H "content-type: application/json" ^
     -d "{\"verb\":\"pr list\",\"repo\":\"acme/app\"}" http://127.0.0.1:%SIDECAR_PORT%/exec
   ```

   `/status` is `200` without a token; everything else is `401` without it.

2. **End to end, from inside the sandbox, in ONE session.** The facade half must
   succeed and the direct half must be denied, or the "capability" is just a
   widened sandbox:

   ```
   saife run --block-net --plugin gh-gateway -- cmd /c ^
     "curl.exe -s -o NUL -w facade=%{http_code} http://gh.sandbox.invalid/status & ^
      curl.exe -s -o NUL -w direct=%{http_connect} https://api.github.com/"
   ```

   Expected `facade=200` and `direct=403`. `--block-net` keeps the session's own
   egress closed while the facade stays relayable.

3. **Byte equivalence.** Fetch the same resource through the facade and as the
   host user directly (`gh pr list --json number …`), then compare `sha256`.
   A `200` and a byte count are not that proof.

## Tests

```powershell
python plugins/gh-gateway/test_sidecar.py -v
```

The suite pins the controls, not the plumbing: an undeclared verb, an absolute
path, a `..` segment, an origin flag, a missing token and a missing binary each
refuse **without spawning a process**; the argv is a list and the child
environment carries the token and none of the sidecar's other secrets; a
malformed frame never becomes a call; the output cap and the timeout kill the
child; a rejected token is a named `502` that names the fix. CI runs the same
suite (`python -m unittest discover -s plugins/gh-gateway`).
