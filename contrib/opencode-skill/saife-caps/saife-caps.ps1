<#
  saife-caps - ask the supervisor what this session is allowed to do, from inside it.

  The session already carries everything needed: HTTP_PROXY points at the supervisor's
  proxy with the session token, and the oracle answers as http://caps.sandbox.invalid/.
  Nothing here holds a credential of its own.

  usage: saife-caps                       # the session card
         saife-caps card
         saife-caps check <absolute-path> [read|write|exec]
         saife-caps host <name>            # may I reach this host?

  exit: 0 granted, 2 unlisted, 3 denied, 1 the question could not be asked
#>
param(
    [Parameter(Position = 0)][string]$Action = "card",
    [Parameter(Position = 1)][string]$Path,
    [Parameter(Position = 2)][string]$Mode = "read"
)

function Fail {
    param([string]$Message)
    [Console]::Error.WriteLine("saife-caps: $Message")
    exit 1
}

# The session marker is the only reliable proof of containment: `saife run` sets
# SAIFE_SESSION_SID on both backends to the id the audit chain and `saife ps` use.
# HTTP_PROXY alone is not proof - a host shell can carry one - and a session with
# no listener has none at all.
$sid = $env:SAIFE_SESSION_SID
if (-not $sid) {
    Fail "not inside a saife session: SAIFE_SESSION_SID is unset (run this under 'saife run')"
}

function Invoke-Oracle {
    param([string]$Url)
    if (-not $env:HTTP_PROXY) {
        Fail "session $sid publishes no oracle: it has no listener (--no-capabilities, or --backend appcontainer with --block-net)"
    }
    $body = & curl.exe -sS --proxy $env:HTTP_PROXY --max-time 15 $Url
    if ($LASTEXITCODE -ne 0) {
        Fail "the oracle is not reachable through the facade (curl exit $LASTEXITCODE)."
    }
    return $body
}

# One place that turns an answer into an exit code, so both questions behave alike.
#
# The "no oracle" case is named from the BODY, not from an environment variable: a
# networked session with --no-capabilities still has HTTP_PROXY, and the proxy answers
# the unregistered mount with a plain `facade_unknown_mount`. Keying on the variable
# would have fallen through to a bare exit 1 with no diagnostic.
function Exit-Decision {
    param([string]$Body, [string]$SessionId)
    $decision = $null
    $reason = $null
    try {
        $parsed = $Body | ConvertFrom-Json
        $decision = $parsed.decision
        $reason = $parsed.reason
    } catch { }

    if (-not $decision) {
        if ($Body -match "facade_unknown_mount") {
            Fail "session $SessionId publishes no oracle: the mount is not registered (--no-capabilities, or a backend with no listener)"
        }
        Fail "the oracle answered something that is not a verdict: $Body"
    }
    Write-Output $Body
    switch ($decision) {
        "granted" { exit 0 }
        "unlisted" { exit 2 }
        "denied" { exit 3 }
        default { Fail "unknown decision '$decision' (reason: $reason)" }
    }
}

switch ($Action) {
    "card" { }
    "check" {
        if (-not $Path) {
            Fail "'check' needs an absolute path, e.g. saife-caps check C:\work\a.txt write"
        }
    }
    "host" {
        if (-not $Path) {
            Fail "'host' needs a name, e.g. saife-caps host crates.io"
        }
    }
    default {
        Fail "unknown action '$Action' (use: card, check <path> [mode], or host <name>)"
    }
}

if ($Action -eq "card") {
    Write-Output (Invoke-Oracle "http://caps.sandbox.invalid/")
    exit 0
}

if ($Action -eq "host") {
    $hostName = [uri]::EscapeDataString($Path)
    $body = Invoke-Oracle "http://caps.sandbox.invalid/check?host=$hostName&mode=connect"
    Exit-Decision -Body $body -SessionId $sid
}

# EscapeDataString turns C:\work\a b into C%3A%5Cwork%5Ca%20b, which is the form the
# oracle decodes. A path the caller already encoded would double-encode, so the shim
# takes a plain path and does the encoding itself.
$encoded = [uri]::EscapeDataString($Path)
$body = Invoke-Oracle "http://caps.sandbox.invalid/check?path=$encoded&mode=$Mode"

# The answer is printed as it arrives: a caller that wants the JSON reads stdout, and a
# caller that wants only a decision reads the exit code. Both come from one request.
Exit-Decision -Body $body -SessionId $sid
