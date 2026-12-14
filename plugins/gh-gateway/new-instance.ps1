#Requires -Version 7.0
# Stamp another gh-gateway instance: one plugin NAME per repository set, sharing
# this directory's sidecar by HARD LINK so the code exists once on disk.
#
#   pwsh -File new-instance.ps1 -Name gh-acme -Repo acme/app
#   pwsh -File new-instance.ps1 -Name gh-acme -Repo acme/app -Verbs 'pr list','pr view'
#   pwsh -File new-instance.ps1 -Name gh-acme -Repo acme/app -WhatIf
#
# Why a name per repository set: the plugin name is what keys the policy file and
# the credential (`saife/<plugin>/<NAME>`), and a session cannot override either.
# The MOUNT stays `gh` in every instance, so the agent skill, the call shape and
# the audit leaf do not change.
#
# Why a hard link and not a copy: `sidecar.py` is the whole implementation, and N
# copies of it drift the moment one is edited. A hard link is the same file under
# a second name - one edit, every instance - and it needs no admin rights, unlike
# a symbolic link.

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    # One lowercase directory label; this is the plugin name and the secret namespace.
    [Parameter(Mandatory)][string]$Name,
    # owner/name, exactly as GitHub spells it.
    [Parameter(Mandatory)][string]$Repo,
    # The verbs this instance may run. A verb the policy omits cannot be called.
    [string[]]$Verbs = @('pr list', 'pr view', 'pr review', 'pr diff', 'issue list', 'issue view', 'run list', 'repo view'),
    # Non-secret limits; see the plugin README.
    [int]$MaxOutputMb = 8,
    [int]$TimeoutSeconds = 120,
    [int]$Concurrent = 4,
    # Plugin root (holds <name>\plugin.json) and the directory the policy file goes in.
    [string]$Root = (Join-Path $env:USERPROFILE '.saife\plugins'),
    [string]$PolicyDir = (Join-Path $env:USERPROFILE '.saife'),
    # The instance this one shares its code with.
    [string]$Source = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'

if ($Name -notmatch '^[a-z0-9][a-z0-9_-]{0,63}$') {
    throw "plugin_name_invalid: '$Name' must be one lowercase label (letters, digits, '_' or '-')"
}
if ($Repo -notmatch '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$') {
    throw "repo_invalid: '$Repo' must look like 'owner/name'"
}
if (-not (Test-Path (Join-Path $Source 'sidecar.py'))) {
    throw "source_invalid: no sidecar.py in '$Source' - pass -Source <the gh-gateway plugin directory>"
}

$dst = Join-Path $Root $Name
$policyPath = Join-Path $PolicyDir "$Name.json"
$sidecar = Join-Path $Source 'sidecar.py'
$manifest = Get-Content (Join-Path $Source 'plugin.json') -Raw | ConvertFrom-Json

if ($Name -eq $manifest.name) {
    throw "name_taken_by_source: '$Name' is the instance this script stamps from; pick another name"
}
if (Test-Path $dst) {
    throw "instance_exists: '$dst' already exists; remove it first, or pick another -Name"
}
if (Test-Path $policyPath) {
    throw "policy_exists: '$policyPath' already exists; remove it first, or pick another -Name"
}

$manifest.name = $Name
$manifest.config.policy_file = "%USERPROFILE%\.saife\$Name.json"

$body = [ordered]@{
    verbs        = @($Verbs)
    repos        = @($Repo)
    max_output_mb = $MaxOutputMb
    timeout_s    = $TimeoutSeconds
    concurrent   = $Concurrent
}

if ($PSCmdlet.ShouldProcess($dst, "create plugin instance '$Name' (hard-linked sidecar, policy $policyPath)")) {
    New-Item -ItemType Directory -Path $dst -Force | Out-Null
    # Same file, second name: editing the source updates every instance.
    New-Item -ItemType HardLink -Path (Join-Path $dst 'sidecar.py') -Target $sidecar | Out-Null
    $manifest | ConvertTo-Json -Depth 8 |
        ForEach-Object { [IO.File]::WriteAllText((Join-Path $dst 'plugin.json'), $_, (New-Object Text.UTF8Encoding($false))) }
    $body | ConvertTo-Json -Depth 4 |
        ForEach-Object { [IO.File]::WriteAllText($policyPath, $_, (New-Object Text.UTF8Encoding($false))) }

    Write-Host "instance: $dst"
    Write-Host "policy:   $policyPath   (repos: $Repo)"
    Write-Host "code:     hard link to $sidecar"
    Write-Host ''
    Write-Host 'next:'
    Write-Host "  echo <token scoped to $Repo> | saife secret set $Name GITHUB_TOKEN"
    Write-Host "  saife run --block-net --plugin $Name -- <agent>"
    Write-Host "  # from inside: curl.exe -s http://gh.sandbox.invalid/verbs"
}
