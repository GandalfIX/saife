---
name: gh-gateway
description: Talk to GitHub from inside the sandbox through the host-side `gh` sidecar at http://gh.sandbox.invalid/. Use whenever a task needs pull requests, issues, workflow runs or review comments and `gh` itself cannot reach GitHub; covers verb discovery, the argv rules, posting free text via stdin, and the frame size limit.
metadata:
  opencode/slash: "true"
---

# GitHub via the `gh-gateway` sidecar

You are running inside a sandbox with **no direct internet access**. A host-side plugin (a
"sidecar") holds the GitHub token, runs `gh.exe` outside the container, and is reachable only at
the reserved hostname `gh.sandbox.invalid`. You name a verb; it checks that verb against a policy
file on the host, spawns `gh`, and returns stdout.

Do **not** run `gh` inside the sandbox. It speaks HTTPS only, the facade is plain HTTP, and by
design there is no token in the container for it to use.

## 1. Discover what this session may do

```powershell
curl.exe -s http://gh.sandbox.invalid/status    # 200, no facade token needed
curl.exe -s http://gh.sandbox.invalid/verbs     # the policy, as loaded
```

`/verbs` answers with the declared verb list, the repository allow-list and the limits:

```json
{"verbs":["pr list","pr view","pr review","api"],"repos":["owner/name"],
 "credential":true,"max_output_mb":8,"timeout_s":120}
```

- `/verbs` is the only truthful list. `pr review` is not implied by `pr view`, and `api` is often
  deliberately absent.
- `/verbs` is also the only place the repositories appear. The same mount serves different
  repository sets in different sessions, so never assume an `owner/name`: read it, and use the
  `repos` entry the session actually reports.
- An empty list means the host policy is missing or invalid. The file is accepted **whole or not
  at all**, so one bad entry zeroes every verb. The policy lives in
  `%USERPROFILE%\.saife\gh-gateway.json`, which is denied to you: ask the operator to fix it.
  Retrying cannot help. Current builds refuse to start the session at all in that case, so a
  missing mount and an empty `/verbs` are the same fault seen from two sides.

## 2. Call one verb

```
POST http://gh.sandbox.invalid/exec
Content-Type: application/json

{"verb":"pr view","repo":"owner/name","args":["60"],"stdin":""}
```

That becomes `gh pr view 60 --repo owner/name` on the host.

- `verb` — a declared subcommand path, spelled exactly as `/verbs` lists it (`pr view`, never `pr`
  or `pr-view`).
- `repo` — `owner/name`. Required for every verb except `api` when `/verbs` lists repositories; the
  sidecar appends `--repo <name>` to the argv.
- `args` — an **array**, one element per argv element. Never a string: there is no quoting to get
  wrong, and one token can never become two arguments.
- `stdin` — text for the command's stdin. This is the only way free text (spaces, quotes,
  newlines, markdown) reaches `gh`.

## 3. Argument rules

| rule | consequence |
|---|---|
| one token, charset `[A-Za-z0-9@._,:=/+*-]`, max 200 characters | no spaces, quotes, backslashes, `%` or `#` inside an argument |
| commas and `=` are allowed | `--json number,title` is fine |
| no absolute paths, no `..` segment | `api` takes `repos/owner/name/...`, never `/repos/...` |
| `--repo`, `-R`, `--hostname`, `-H` are refused inside `args` | let the `repo` field carry the repository |
| a flag that needs a space-value cannot be expressed | send the value through `stdin` instead |

## 4. Posting text: reviews, comments, bodies

`gh` can read the body from stdin, so markdown never has to become an argument:

```json
{"verb":"pr review","repo":"owner/name",
 "args":["60","--comment","--body-file","-"],
 "stdin":"<the review markdown>"}
```

Build the frame from a file rather than hand-escaping it:

```powershell
# write the markdown to $body.md first, then:
$body = Get-Content -Raw $body.md
$req  = @{ verb='pr review'; repo='owner/name'
           args=@('60','--comment','--body-file','-'); stdin=$body } |
        ConvertTo-Json -Compress -Depth 4
[IO.File]::WriteAllText("$env:TEMP\gh-request.json", $req, (New-Object Text.UTF8Encoding($false)))
curl.exe -s -w "`nHTTP=%{http_code}`n" -X POST -H "content-type: application/json" `
  --data-binary "@$env:TEMP\gh-request.json" http://gh.sandbox.invalid/exec
```

**Frame limit: 1 MiB** for the whole request body, enforced by the supervisor before the sidecar
is reached; above it the relay answers `413 facade_body_too_large`. Two practical notes:

- `ConvertTo-Json` escapes non-ASCII as `\uXXXX` and can inflate a body to about twice its size.
  For a large non-ASCII body, build the JSON with
  `python -c "import json;print(json.dumps(d, ensure_ascii=False))"` instead.
- A body near 1 MiB may make curl add `Expect: 100-continue`, which the forward path refuses with
  `400 Expect is not supported`. Add `-H "Expect:"` to reach the size check, or keep the body
  smaller.

If a body well under 1 MiB answers `400 body must be JSON`, the frame was truncated: older builds
of the relay cut bodies at 4096 bytes. Split the text across calls, or have the operator update.

## 5. Verb recipes

Replace `owner/name` and the numbers with your own.

| goal | call |
|---|---|
| read a PR (human text, includes the body) | `{"verb":"pr view","repo":"owner/name","args":["60"]}` |
| review state | `{"verb":"pr view","repo":"owner/name","args":["60","--json","reviews"]}` |
| the diff | `{"verb":"pr diff","repo":"owner/name","args":["60"]}` |
| list open PRs | `{"verb":"pr list","repo":"owner/name","args":["--state","open","--limit","20"]}` |
| submit a review | `pr review` with `--comment` / `--approve` / `--request-changes` and `--body-file -` |
| an issue | `{"verb":"issue view","repo":"owner/name","args":["42"]}` |
| workflow runs | `{"verb":"run list","repo":"owner/name","args":["--limit","10"]}` |
| raw REST | `{"verb":"api","args":["repos/owner/name/pulls/60"]}` |

`api` is the escape hatch, and it is bounded by the token alone: it takes the repository in its
path, so the allow-list cannot apply to it. Do not send a `repo` field with `api` — `gh api` has
no `--repo` flag and the sidecar answers `400 api_takes_no_repo`.

## 6. Response codes

| code | body | meaning |
|---|---|---|
| 200 | stdout | success; empty output is still success (`gh pr review` prints nothing) |
| 400 | `body must be JSON` | malformed or truncated frame |
| 400 | `api_takes_no_repo` | a `repo` field on the `api` verb |
| 400 | `repo_required` | the policy declares repositories, so name one |
| 400 | `argument may not …` | a token failed the charset or path rule |
| 401 | — | you reached the sidecar port directly, bypassing the proxy |
| 403 | `verb_not_declared`, `repo_not_declared` | policy, not a transient failure |
| 403 | `facade_requires_http` | you used `https` to the mount |
| 404 | `facade_unknown_mount` | the session was not started with the plugin |
| 502 | `gh_failed`, `credential_rejected`, `token_scope_insufficient`, `output_cap` | `gh` ran and failed; the text after the colon is gh's own |
| 503 | `credential_missing`, `sidecar_busy` | the policy's credential is not stored, or the concurrency cap is full |
| 504 | `gh timed out` | the verb exceeded `timeout_s` |

## 7. If it fails

| symptom | meaning | action |
|---|---|---|
| `/verbs` shows `verbs: []`, or the mount is 404 | the host policy is absent or invalid, or the session was started without the plugin | report it; retrying cannot help |
| `403 verb_not_declared` | the verb is not in the policy, or you misspelled it | ask for the verb or change your call; do not retry |
| `400 body must be JSON` | frame truncated or malformed | check the JSON, shrink or split the body |
| `502 … Resource not accessible by personal access token` | the token authenticated but may not write | operator re-scopes the token (e.g. *Pull requests: Read and write*), and selects the repository |
| `502 credential_rejected` | GitHub refused the token | operator re-stores it: `saife secret set gh-gateway <NAME>`; `/status` names the credential in use |
| `503 sidecar_busy` | too many calls in flight | wait, then retry once |
| `502 unknown flag: --repo` | `api` called with a `repo` field | drop the field; put the repo in the path |

## 8. Verify a write before claiming success

A `200` proves `gh` exited 0, not that GitHub stored what you meant. Read it back: after
`pr review`, fetch `pr view <n> --json reviews` and check the review's `commit.oid` matches the
commit you reviewed. A silent no-op and a real post look identical from the 200 alone.

## Do not

- Do not try `https://api.github.com` or any direct GitHub host. Policy denies `CONNECT`, and no
  grant changes that; the facade exists so the real host is never reachable from here.
- Do not use `https://gh.sandbox.invalid/`. The mount is plain HTTP only
  (`403 facade_requires_http`).
- Do not look for `GH_TOKEN` in your environment. It is not there by design, and printing one is
  the failure this gateway exists to prevent.
- Do not loop-retry a `403` or a `502`. Every call costs a host process and leaves an audit record
  (verb, repository, argument digest, exit code, bytes) — a retry storm is visible to the operator.
