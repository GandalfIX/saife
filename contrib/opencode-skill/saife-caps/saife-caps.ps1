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
if (-not $env:HTTP_PROXY) {
    Fail "session $sid publishes no oracle: it has no listener (--no-capabilities, or --backend appcontainer with --block-net)"
}

function Invoke-Oracle {
    param([string]$Url)
    $body = & curl.exe -sS --proxy $env:HTTP_PROXY --max-time 15 $Url
    if ($LASTEXITCODE -ne 0) {
        Fail "the oracle is not reachable through the facade (curl exit $LASTEXITCODE). An appcontainer session with --block-net has no listener to ask."
    }
    return $body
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
    Write-Output $body
    $decision = $null
    try { $decision = ($body | ConvertFrom-Json).decision } catch { }
    switch ($decision) {
        "granted" { exit 0 }
        "unlisted" { exit 2 }
        "denied" { exit 3 }
        default { exit 1 }
    }
}

# EscapeDataString turns C:\work\a b into C%3A%5Cwork%5Ca%20b, which is the form the
# oracle decodes. A path the shell already encoded would double-encode, so callers
# pass a plain path.
$encoded = [uri]::EscapeDataString($Path)
$body = Invoke-Oracle "http://caps.sandbox.invalid/check?path=$encoded&mode=$Mode"

# The answer is printed as it arrives: a caller that wants the whole JSON reads stdout,
# and a caller that wants a decision reads the exit code. Both come from one request.
Write-Output $body

$decision = $null
try { $decision = ($body | ConvertFrom-Json).decision } catch { }

switch ($decision) {
    "granted" { exit 0 }
    "unlisted" { exit 2 }
    "denied" { exit 3 }
    default { exit 1 }
}
