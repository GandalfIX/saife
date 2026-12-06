# saife-caps (opencode skill)

The capability oracle, for an agent working **inside** a session: ask what the policy says
about one path before you assume it, instead of discovering it by failing.

| file | what it is |
|---|---|
| `EXPLANATION.md` | the reference the skill is written from: the contract, the three answers, what the oracle leaves out, and where it is reachable |
| `SKILL.md` | the skill itself, written from that reference |
| `saife-caps.ps1` | a one-call shim: `card`, or `check <path> [mode]` with an exit code per decision |

## Why a shim *and* a skill

A skill is prompt-level advice; a model can misremember a URL or invent a field. The shim
makes the common case one command, and the facade makes the wrong case impossible: the mount
declares exactly `GET /` and `GET /check`, the request type has no field for anything else,
and the answer comes from the rules the supervisor applied to this session.

Neither file is enforcement. If they disagree with the socket, the socket wins.

## Install (not automated)

```powershell
# inside the session, on PATH
Copy-Item .\saife-caps.ps1 "$env:USERPROFILE\.local\bin\saife-caps.ps1"

# skill, for opencode
Copy-Item .\SKILL.md "$env:USERPROFILE\.config\opencode\skills\saife-caps\SKILL.md"
```

These live in the repo, not in an installed build: the mount ships with the capability
oracle, which is not in a released version yet.
