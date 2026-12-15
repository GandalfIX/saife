# Code scanning: decisions on dismissed alerts

Every dismissal in this repo names the alert id, the reason, and the condition
that would make it a true positive. Dismissed does not mean "ignore the rule":
the rule keeps running everywhere, and a new instance elsewhere opens a new
alert.

## Why not suppress in code

- **Rust has no in-code suppression.** CodeQL's suppression comments
  (`// codeql[query-id]`, `// lgtm[query-id]`) are implemented per language by
  an `AlertSuppression.ql` query. The Rust query pack does not ship one
  (github/codeql#11427: the supported mechanism is a UI dismissal).
- **The repository uses default setup.** Default setup reads no configuration
  file, so a `codeql-config.yml` with path or query filters does not apply.
- **A `query-filters` exclusion would be global.** Excluding a rule through a
  config file excludes it for the WHOLE repository - unacceptable here, where
  the same rule guards `net/proxy.rs`, `net/prompt.rs` and `plugin/sidecar.rs`,
  the places real credentials actually travel.

The decision therefore lives in this file, and the alerts carry the reason
"used in tests" with a comment pointing here.

## `rust/cleartext-logging` on the audit module (9 alerts, PR #55)

**Alerts:** code-scanning 43-49 (`src/audit/show.rs`) and 50-51
(`src/audit/verify.rs`).

**What the query reports:** the `session_id` parameter of `render_summary`
reaches a log-like sink - in all nine cases the failure message of an
`assert!(...)` in an in-module `#[cfg(test)]` test, which interpolates the
rendered report (`{out}`, `{r}`).

**Why it is a false positive:**

1. **The value is not a secret.** `session_id` is a validated name, not a
   credential: [`validate_session_id`](../src/audit/mod.rs) accepts 1-64
   characters of `[A-Za-z0-9._-]` and refuses `.`/`..`. The bearer credential
   in this product is the per-session facade token (`BCryptGenRandom`,
   `X-Facade-Token`), and the signing key is CNG-held; neither appears in these
   flows. The query marks the parameter sensitive by NAME heuristic
   (session-identifier shaped), not by tracing it to a secret.
2. **Writing the session id is the module's contract.** The audit chain exists
   to record which session did what; `render_summary` starts with
   `Session {session_id}` and `saife audit show` prints it by design. The
   production sink for that value (`print!` in `show.rs`) is not flagged.
3. **The sinks are test assertions.** They run only on failure, into the test
   harness capture, and carry fixture values (`"sid-render"`,
   `"mutant-gaps-show-sig"`).

**What would make it a true positive** - reopen then:

- the session id gains credential semantics (used as an authentication token,
  a shared secret, or a capability rather than a label);
- a facade token, signing key or a credential-file CONTENT joins a flow to a
  log sink or a test assertion message;
- `render_summary` (or a successor) starts writing to a file or a remote sink
  outside the ACL-restricted audit directory.

## `py/command-line-injection` in the argv-spawning plugins (alerts 17, 18, 62)

**Alerts:** 17 and 18 (`plugins/ssh-gateway/sidecar.py`, dismissed before this
section existed), 62 (`plugins/gh-gateway/sidecar.py`, the `Popen` in `run_gh`).

**What the query reports:** a value taken from the HTTP request body reaches a
child process's argument list, so the workload on the other end chooses what
runs on the host, with the host's rights.

**Why it is a false positive:** running a command the caller NAMES, on a
host-side connection, is the product. The deputy boundary is the point - the
session holds no credential, the sidecar holds it, and the commands it may run
are written in a policy file the operator owns. What bounds it holds in two
layers, so a handler check and a sink check cannot drift apart:

1. **An argv list, never a shell.** `Popen([...])` with no `shell=True` and no
   string concatenation: no metacharacter can start a second command, and no
   quoting rule applies.
2. **The verb must be a declared verb.** `VERB_RE` bounds the shape, then
   membership in the policy's `verbs` is required before anything spawns
   (`verb_not_declared`, 403). The executable and its subcommand are therefore
   as narrow as the operator's file, not as narrow as the caller's request.
3. **Every argument token is charset-checked** (`ARG_RE`), then refused when it
   is absolute, contains `..`, or names an origin (`--repo`, `-R`, `--hostname`,
   `-H`): the repository and the host come from the request's `repo` field,
   which `REPO_RE` and the policy's `repos` allow-list bound.
4. **The sink re-validates.** `run_gh` repeats the verb, repo and token checks
   before it builds the command, so a later call site cannot reach `Popen`
   without them.
5. **A refusal spawns nothing**, and `test_sidecar.py` pins each one
   (`verb_not_declared`, `arg_token`, the `-R` override, `api_takes_no_repo`,
   `repo_required`).

**Why a dismissal and not a redesign:** the alternative is config-defined
commands with no free arguments, which removes the argv dialect that makes the
mount usable (`pr view 60 --json reviews`). That is a protocol decision, not a
reaction to a scanner.

**What would make it a true positive** - reopen then:

- `shell=True` appears, argv elements are joined into one string, or a token is
  split on whitespace before the spawn;
- an argument can select a repository, a host, or an origin the policy does not
  declare (today each is refused before the spawn);
- `run_gh` (or its successor) stops re-validating, so a caller reaches `Popen`
  with a token no handler checked;
- the policy file becomes writable by the sidecar's own principal, so the set of
  runnable commands is no longer the operator's.

## Adding a dismissal

Add a section here first, then dismiss the alert with the matching reason and
a link to the section. A dismissal without a section here is a review finding
against the change that dismissed it.
