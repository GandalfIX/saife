---
name: saife-caps
description: "Use before you assume a path is writable or readable inside a saife session. Asks the supervisor what the policy says, and returns granted, denied or unlisted."
---

# Asking the sandbox what you may do

Inside a saife session you cannot see the policy. Do not guess it, and do not open a
path to find out. Ask the supervisor: it answers from the rules it applied to your
session, and it answers in one request.

```powershell
saife-caps card                                   # what this session was given
saife-caps check C:\work\repo\src\main.rs write   # one path, one mode
saife-caps host crates.io                         # may I reach this host?
```

Answer for one path:

```json
{"schema":1,"path":"C:\\work\\repo\\src\\main.rs","mode":"write",
 "decision":"granted","reason":"granted_readwrite"}
```

## Are you inside a session?

Check `SAIFE_SESSION_SID`. `saife run` sets it on both backends, to the same id the
audit chain and `saife ps` use, so it is also the handle you quote when you report
something:

```powershell
if (-not $env:SAIFE_SESSION_SID) { "not in a saife session" }
```

`HTTP_PROXY` is not proof of anything: a host shell can carry one, and a session with
no listener has none. So there are three distinct situations, and only the second is a
sandbox policy refusal:

| marker | proxy | situation |
|---|---|---|
| `SAIFE_SESSION_SID` set | `HTTP_PROXY` set | a session with the oracle - just ask |
| `SAIFE_SESSION_SID` set | no `HTTP_PROXY` | a session with NO oracle (`--no-capabilities`, or `appcontainer --block-net`): try the operation once |
| unset | anything | not contained: do not report sandbox limits at all |

## The three answers

| `decision` | what it means | what you do |
|---|---|---|
| `granted` | a rule allows this mode here | proceed |
| `denied` | a rule **names** this path, and the class says why | stop. Report the class. Never look for a way around it |
| `unlisted` | no rule mentions it | try it once. If it fails, report the path and stop |

`denied` and `unlisted` are not the same thing. `denied` is a security boundary: an
exposure has to be decided by the operator, before the session starts. `unlisted` is
the default no, which the operating system may still allow for its own system
directories. That is why a read there can work without a grant.

A host answer reads the same way: `granted` means an allow-list entry covers the name.
It is a NAME-level answer; the proxy still checks the address the name resolves to, so a
`granted` host can still be refused at connect time. `unlisted` says `no_static_rule`,
and the `prompt` field tells you whether the session would ask the operator for an
unlisted host. A learned decision or an answer the operator already gave can still admit
it, which is why the action on `unlisted` is "try once", not "give up".

Exit codes, if you would rather branch than parse:

| code | meaning |
|---|---|
| 0 | `granted` |
| 2 | `unlisted` |
| 3 | `denied` |
| 1 | the request failed (no proxy, no mount, bad arguments) |

## Rules

1. Ask before a write you are not sure about. Ask once per distinct path, not per
   operation in a loop.
2. On `denied`, stop. Do not copy the file somewhere else, do not rename it, do not ask
   the human to run a command on the host. Report the class — `credential_store`,
   `credential_tool`, `control_plane` or `policy_deny` — and continue with the rest of
   the task. `credential_store` and `control_plane` can never be opened; the operator
   has to change the machine, not the session.
3. On `unlisted`, try once. A failure is the expected default, not a sandbox fault.
4. **The operating system wins.** If the answer is `granted` and the write still fails,
   the file system is the truth: read the error, do not retry blindly.
5. Do not paste the card into your plan or your notes. It is a map of this session, and
   it is not interesting to anyone reading your output later.
6. Never treat an answer as permission you did not have. The answer describes the
   session; it does not grant anything.

## The card is a summary, not a plan

`saife-caps card` answers "what was this session given". Read it once, keep the write
roots in mind, and ask about individual paths as you go. Do not paste it into your
output: it is a map of one session and it is noise to whoever reads you later.

## When the command says the mount is missing

The shim separates the two cases by name, because they call for different behaviour:

| message | meaning | what you do |
|---|---|---|
| `not inside a saife session: SAIFE_SESSION_SID is unset` | there is no sandbox around you | do not report sandbox limits at all |
| `session <sid> publishes no oracle` | you ARE contained; this session has no listener (`--no-capabilities`, or `appcontainer --block-net`) | try the operation once and report what the OS said |

The same applies when the mount is reachable but answers `404`: the session exists and
its oracle is off. Never invent a policy in that case, and never conclude from a missing
oracle that you are unconstrained.

Full reference, including what the card contains and what it deliberately leaves out:
`EXPLANATION.md` next to this file.
