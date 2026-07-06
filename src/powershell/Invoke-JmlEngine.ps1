<#
.SYNOPSIS
JML lifecycle engine - reads an HR feed, diffs it against Entra ID + Okta,
and executes joiner/mover/leaver actions. Dry-run by default.

.DESCRIPTION
Safety model:
  1. Dry-run is the DEFAULT. Nothing mutates until you pass -Apply.
  2. -Offline runs identical logic against data/mock_directory_state.json -
     the whole engine is testable with zero tenants and zero credentials.
  3. Online mode refuses to start while config.json contains placeholders.
  4. Group changes are constrained to managed prefixes from role-mapping.json.

Every action lands in a JSONL audit log (logs/). Leavers get an offboarding
evidence report (out/<run>/evidence/, self-hashed with SHA-256).

.PARAMETER Feed
Path to the HR feed CSV.

.PARAMETER Mode
auto (default) processes everything the classifier finds; joiner/mover/leaver
restrict the run to one action type.

.PARAMETER ConfigPath
Defaults to config.example.json, which is fine for -Offline. Online mode
needs your own config.json (gitignored).

.PARAMETER Offline
Use the mock directory state instead of live tenants.

.PARAMETER Apply
Actually make changes. Without it you get a full plan and no mutations.

.EXAMPLE
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1.csv -Offline

.EXAMPLE
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1.csv -Offline -Apply

.EXAMPLE
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1.csv -ConfigPath ./config.json -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Feed,
    [ValidateSet('auto', 'joiner', 'mover', 'leaver')][string]$Mode = 'auto',
    [string]$ConfigPath,
    [switch]$Offline,
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '..' '..')
. (Join-Path $PSScriptRoot 'lib' 'Jml.Common.ps1')
. (Join-Path $PSScriptRoot 'lib' 'Jml.Auth.ps1')
. (Join-Path $PSScriptRoot 'lib' 'Jml.Directory.ps1')
. (Join-Path $PSScriptRoot 'lib' 'Jml.Actions.ps1')

if (-not $ConfigPath) { $ConfigPath = Join-Path $RepoRoot 'config.example.json' }
$config = Read-JmlConfig -Path $ConfigPath
$runId = New-JmlRunId
$script:JmlCounts = @{ joiner = 0; mover = 0; leaver = 0; noop = 0; errors = 0 }

Initialize-JmlAudit -LogDir (Join-Path $RepoRoot 'logs') -RunId $runId -DryRun (-not $Apply)

$ctx = @{
    Offline = [bool]$Offline
    Apply   = [bool]$Apply
    Config  = $config
    Mapping = Read-JmlRoleMapping -Path (Join-Path $RepoRoot 'role-mapping.json')
    OutDir  = Join-Path $RepoRoot 'out' $runId
}

if ($Offline) {
    $statePath = Join-Path $RepoRoot ($config.engine.mock_state_path -replace '^\./', '')
    $ctx.MockStatePath = $statePath
    $ctx.Mock = Get-Content $statePath -Raw | ConvertFrom-Json -AsHashtable
    Write-JmlAudit -System engine -Action session.start -Target offline -Result ok `
        -Detail @{ state = (Split-Path $statePath -Leaf); apply = [bool]$Apply } | Out-Null
}
else {
    if (Test-JmlConfigIsPlaceholder -Config $config) {
        throw ('Refusing online mode: config still contains placeholder values. ' +
            'Copy config.example.json to config.json and fill in your lab tenant ' +
            'per docs/EXECUTION-GUIDE.md, or run with -Offline.')
    }
    $ctx.GraphBase = $config.entra.graph_base_url
    $ctx.GraphToken = Get-JmlGraphToken -EntraConfig $config.entra
    $ctx.OktaBase = $config.okta.org_url.TrimEnd('/') + '/api/v1'
    $ctx.OktaToken = [Environment]::GetEnvironmentVariable($config.okta.api_token_env_var)
    if (-not $ctx.OktaToken) {
        throw "Set $($config.okta.api_token_env_var) in the environment (never in config files)."
    }
    Write-JmlAudit -System engine -Action session.start -Target online -Result ok `
        -Detail @{ apply = [bool]$Apply } | Out-Null
}

# ---- load + validate feed ---------------------------------------------------
$feedRows = @(Import-Csv -Path $Feed | ForEach-Object {
        $ht = @{}; $_.PSObject.Properties | ForEach-Object { $ht[$_.Name] = $_.Value }; $ht })
$required = @('employee_id', 'user_principal_name', 'department', 'job_title',
    'employment_status', 'display_name', 'manager_id')
$missing = @($required | Where-Object { $_ -notin $feedRows[0].Keys })
if ($missing.Count -gt 0) { throw "Feed is missing required columns: $($missing -join ', ')" }
Write-JmlAudit -System engine -Action feed.load -Target (Split-Path $Feed -Leaf) -Result ok `
    -Detail @{ rows = $feedRows.Count } | Out-Null

$byEmp = @{}
foreach ($r in $feedRows) { $byEmp[$r.employee_id] = $r }

# ---- classify ----------------------------------------------------------------
$actions = [System.Collections.Generic.List[object]]::new()
foreach ($r in $feedRows) {
    $existing = Get-JmlEntraUser -Ctx $ctx -Upn $r.user_principal_name
    if ($r.employment_status -eq 'Terminated') {
        if ($existing -and $existing.accountEnabled) { $actions.Add(@('leaver', $r, $existing)) }
        else { $script:JmlCounts.noop++ }
    }
    elseif ($null -eq $existing) { $actions.Add(@('joiner', $r, $null)) }
    elseif ($existing.department -ne $r.department -or $existing.jobTitle -ne $r.job_title) {
        $actions.Add(@('mover', $r, $existing))
    }
    else { $script:JmlCounts.noop++ }
}
# leavers first, then movers, then joiners - access removal wins the race
$order = @{ leaver = 0; mover = 1; joiner = 2 }
$actions = @($actions | Sort-Object { $order[$_[0]] })
Write-JmlAudit -System engine -Action classify -Target feed -Result ok -Detail @{
    leavers = @($actions | Where-Object { $_[0] -eq 'leaver' }).Count
    movers  = @($actions | Where-Object { $_[0] -eq 'mover' }).Count
    joiners = @($actions | Where-Object { $_[0] -eq 'joiner' }).Count
    noop    = $script:JmlCounts.noop
} | Out-Null

if ($Mode -ne 'auto') { $actions = @($actions | Where-Object { $_[0] -eq $Mode }) }

# ---- execute -----------------------------------------------------------------
foreach ($a in $actions) {
    $kind, $row, $existing = $a
    try {
        switch ($kind) {
            'joiner' { Invoke-JmlJoiner -Ctx $ctx -Row $row -ByEmp $byEmp }
            'mover'  { Invoke-JmlMover -Ctx $ctx -Row $row -Existing $existing -ByEmp $byEmp }
            'leaver' { Invoke-JmlLeaver -Ctx $ctx -Row $row -Existing $existing -ByEmp $byEmp }
        }
    }
    catch {
        $script:JmlCounts.errors++
        Write-JmlAudit -System engine -Action "$kind.failed" -Target $row.user_principal_name `
            -Result error -ErrorMessage $_.Exception.Message | Out-Null
    }
}

if ($Offline -and $Apply) {
    $ctx.Mock | ConvertTo-Json -Depth 10 | Set-Content -Path $ctx.MockStatePath
    Write-JmlAudit -System engine -Action state.persist `
        -Target (Split-Path $ctx.MockStatePath -Leaf) -Result ok | Out-Null
}
Write-JmlAudit -System engine -Action session.end -Target summary -Result ok `
    -Detail $script:JmlCounts | Out-Null

$modeLabel = $Apply ? 'APPLY' : 'DRY-RUN (no changes made)'
Write-Host ""
Write-Host "=== JML run $runId [$modeLabel] ==="
Write-Host ("  joiners: {0}  movers: {1}  leavers: {2}  no-op: {3}  errors: {4}" -f
    $script:JmlCounts.joiner, $script:JmlCounts.mover, $script:JmlCounts.leaver,
    $script:JmlCounts.noop, $script:JmlCounts.errors)
Write-Host "  audit log: logs/jml-run-$runId.jsonl"
if (Test-Path (Join-Path $ctx.OutDir 'notifications')) { Write-Host "  notifications: out/$runId/notifications/" }
if (Test-Path (Join-Path $ctx.OutDir 'evidence')) { Write-Host "  evidence: out/$runId/evidence/" }

exit ($script:JmlCounts.errors -gt 0 ? 1 : 0)
