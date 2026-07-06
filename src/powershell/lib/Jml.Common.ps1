# Jml.Common.ps1 - config, structured audit logging, role-mapping resolution.
# Dot-sourced by Invoke-JmlEngine.ps1. Requires PowerShell 7+.

Set-StrictMode -Version Latest

function Read-JmlConfig {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path $Path)) { throw "Config not found: $Path" }
    Get-Content $Path -Raw | ConvertFrom-Json -AsHashtable
}

function Test-JmlConfigIsPlaceholder {
    param([Parameter(Mandatory)][hashtable]$Config)
    $blob = $Config | ConvertTo-Json -Depth 10
    foreach ($marker in @('YOUR-', 'YOURTENANT', 'dev-00000000')) {
        if ($blob -like "*$marker*") { return $true }
    }
    return $false
}

function New-JmlRunId {
    (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + '-' +
        ([guid]::NewGuid().ToString('N').Substring(0, 6))
}

function Initialize-JmlAudit {
    param(
        [Parameter(Mandatory)][string]$LogDir,
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][bool]$DryRun
    )
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    $script:JmlAudit = @{
        RunId  = $RunId
        DryRun = $DryRun
        Seq    = 0
        Path   = Join-Path $LogDir "jml-run-$RunId.jsonl"
        Events = [System.Collections.Generic.List[hashtable]]::new()
    }
}

function Write-JmlAudit {
    <#
    .SYNOPSIS
    Appends one structured event to the JSONL audit log and returns it.
    Every action the engine takes - planned or applied - flows through here.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('engine', 'entra', 'okta')][string]$System,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][ValidateSet('planned', 'ok', 'skipped', 'error')][string]$Result,
        [hashtable]$Detail = @{},
        [string]$ErrorMessage
    )
    $script:JmlAudit.Seq++
    $evt = [ordered]@{
        ts     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssK')
        run_id = $script:JmlAudit.RunId
        seq    = $script:JmlAudit.Seq
        mode   = if ($script:JmlAudit.DryRun) { 'dry-run' } else { 'apply' }
        system = $System
        action = $Action
        target = $Target
        result = $Result
        detail = $Detail
    }
    if ($ErrorMessage) { $evt.error = $ErrorMessage }
    ($evt | ConvertTo-Json -Depth 8 -Compress) | Add-Content -Path $script:JmlAudit.Path
    $ht = @{}; foreach ($k in $evt.Keys) { $ht[$k] = $evt[$k] }
    $script:JmlAudit.Events.Add($ht)
    return $ht
}

function Invoke-JmlAction {
    <#
    .SYNOPSIS
    Uniform execute-or-plan wrapper. In dry-run the scriptblock never runs;
    in apply mode errors are caught, counted, and land in the audit log
    instead of killing the run. One user's bad data must never block the
    other 249 - that's non-negotiable for a lifecycle engine.
    #>
    param(
        [Parameter(Mandatory)][string]$System,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][scriptblock]$Do,
        [hashtable]$Detail = @{}
    )
    if ($script:JmlAudit.DryRun) {
        return Write-JmlAudit -System $System -Action $Action -Target $Target -Result planned -Detail $Detail
    }
    try {
        & $Do | Out-Null
        return Write-JmlAudit -System $System -Action $Action -Target $Target -Result ok -Detail $Detail
    }
    catch {
        $script:JmlCounts.errors++
        return Write-JmlAudit -System $System -Action $Action -Target $Target -Result error `
            -Detail $Detail -ErrorMessage $_.Exception.Message
    }
}

function Read-JmlRoleMapping {
    param([Parameter(Mandatory)][string]$Path)
    Get-Content $Path -Raw | ConvertFrom-Json -AsHashtable
}

function Resolve-JmlTargetAccess {
    <#
    .SYNOPSIS
    Resolves department + job title to target access: defaults + department
    base + title overlays, unioned. Same algorithm as the Python variant and
    tools/build_mock_state.py - if you change one, change all three (or
    better, don't: this is why role-mapping.json is the single source of truth
    and the resolution logic is deliberately dumb).
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Mapping,
        [Parameter(Mandatory)][string]$Department,
        [Parameter(Mandatory)][string]$JobTitle
    )
    $entra = [System.Collections.Generic.HashSet[string]]::new()
    $okta = [System.Collections.Generic.HashSet[string]]::new()
    $lic = [System.Collections.Generic.HashSet[string]]::new()

    foreach ($g in $Mapping.defaults.entra_groups) { [void]$entra.Add($g) }
    foreach ($g in $Mapping.defaults.okta_groups) { [void]$okta.Add($g) }
    foreach ($l in $Mapping.defaults.licenses) { [void]$lic.Add($l) }

    if ($Mapping.departments.ContainsKey($Department)) {
        $d = $Mapping.departments[$Department]
        foreach ($g in $d.entra_groups) { [void]$entra.Add($g) }
        foreach ($g in $d.okta_groups) { [void]$okta.Add($g) }
        foreach ($l in $d.licenses) { [void]$lic.Add($l) }
    }
    foreach ($ov in $Mapping.title_overlays) {
        if (-not $ov.ContainsKey('match')) { continue }
        if ($JobTitle -notlike "*$($ov.match)*") { continue }
        if ($ov.departments -and $Department -notin $ov.departments) { continue }
        foreach ($g in $ov.entra_groups) { [void]$entra.Add($g) }
        foreach ($g in $ov.okta_groups) { [void]$okta.Add($g) }
        foreach ($l in $ov.licenses) { [void]$lic.Add($l) }
    }
    @{
        Entra    = @($entra | Sort-Object)
        Okta     = @($okta | Sort-Object)
        Licenses = @($lic | Sort-Object)
    }
}

function Test-JmlManagedEntraGroup {
    param([hashtable]$Mapping, [string]$Group)
    $Group.StartsWith($Mapping.managed_scopes.entra_group_prefix)
}

function Test-JmlManagedOktaGroup {
    param([hashtable]$Mapping, [string]$Group)
    foreach ($p in $Mapping.managed_scopes.okta_group_prefixes) {
        if ($Group.StartsWith($p)) { return $true }
    }
    return $false
}

function New-JmlInitialPassword {
    param([int]$Length = 24)
    # RandomNumberGenerator, not Get-Random: initial credentials deserve CSPRNG
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%*'
    $bytes = [byte[]]::new($Length)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}
