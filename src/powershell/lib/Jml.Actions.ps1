# Jml.Actions.ps1 - the joiner / mover / leaver playbooks.
# Ordering rule enforced by the engine: leavers run first, then movers, then
# joiners. If the same run both terminates an admin and onboards their
# replacement, access removal must win the race.

Set-StrictMode -Version Latest

function Write-JmlNotification {
    param([hashtable]$Ctx, [string]$Kind, [hashtable]$Row, [string[]]$BodyLines)
    $dir = Join-Path $Ctx.OutDir 'notifications'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $file = Join-Path $dir "$Kind-$($Row.user_principal_name.Split('@')[0]).md"
    Set-Content -Path $file -Value ($BodyLines -join "`n")
    Write-JmlAudit -System engine -Action "notify.$Kind" -Target $Row.user_principal_name `
        -Result ($script:JmlAudit.DryRun ? 'planned' : 'ok') -Detail @{ file = (Split-Path $file -Leaf) } | Out-Null
}

function Invoke-JmlJoiner {
    param([hashtable]$Ctx, [hashtable]$Row, [hashtable]$ByEmp)
    $upn = $Row.user_principal_name
    $access = Resolve-JmlTargetAccess -Mapping $Ctx.Mapping -Department $Row.department -JobTitle $Row.job_title
    $mgrUpn = $null
    if ($Row.manager_id -and $ByEmp.ContainsKey($Row.manager_id)) {
        $mgrUpn = $ByEmp[$Row.manager_id].user_principal_name
    }

    Invoke-JmlAction -System entra -Action 'user.create' -Target $upn `
        -Detail @{ department = $Row.department; jobTitle = $Row.job_title } `
        -Do { New-JmlEntraUser -Ctx $Ctx -Row $Row } | Out-Null
    if ($mgrUpn) {
        Invoke-JmlAction -System entra -Action 'user.manager.set' -Target $upn `
            -Detail @{ manager = $mgrUpn } `
            -Do { Set-JmlEntraManager -Ctx $Ctx -Upn $upn -ManagerUpn $mgrUpn } | Out-Null
    }
    foreach ($g in $access.Entra) {
        if (-not (Test-JmlEntraGroupExists -Ctx $Ctx -Group $g)) {
            $script:JmlCounts.errors++
            Write-JmlAudit -System entra -Action 'group.member.add' -Target $upn -Result error `
                -Detail @{ group = $g } `
                -ErrorMessage "group '$g' not found - role mapping references a group that doesn't exist" | Out-Null
            continue
        }
        $gLocal = $g
        Invoke-JmlAction -System entra -Action 'group.member.add' -Target $upn -Detail @{ group = $gLocal } `
            -Do { Add-JmlEntraGroupMember -Ctx $Ctx -Upn $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }
    foreach ($sku in $access.Licenses) {
        $skuLocal = $sku
        Invoke-JmlAction -System entra -Action 'license.assign' -Target $upn -Detail @{ sku = $skuLocal } `
            -Do { Add-JmlEntraLicense -Ctx $Ctx -Upn $upn -SkuPart $skuLocal }.GetNewClosure() | Out-Null
    }

    Invoke-JmlAction -System okta -Action 'user.create' -Target $upn `
        -Do { New-JmlOktaUser -Ctx $Ctx -Row $Row } | Out-Null
    foreach ($g in $access.Okta) {
        if (-not (Test-JmlOktaGroupExists -Ctx $Ctx -Group $g)) {
            $script:JmlCounts.errors++
            Write-JmlAudit -System okta -Action 'group.member.add' -Target $upn -Result error `
                -Detail @{ group = $g } -ErrorMessage "group '$g' not found in Okta" | Out-Null
            continue
        }
        $gLocal = $g
        Invoke-JmlAction -System okta -Action 'group.member.add' -Target $upn -Detail @{ group = $gLocal } `
            -Do { Add-JmlOktaGroupMember -Ctx $Ctx -Login $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }

    Write-JmlNotification -Ctx $Ctx -Kind joiner -Row $Row -BodyLines @(
        "# New starter provisioned: $($Row.display_name)"
        ''
        "- **Role:** $($Row.job_title), $($Row.department)"
        "- **Manager:** $($mgrUpn ?? 'unassigned - HR feed had no manager')"
        "- **Sign-in:** $upn (temporary password via the separate first-day channel, never email)"
        "- **Access granted (Entra):** $($access.Entra -join ', ')"
        "- **Access granted (Okta):** $($access.Okta -join ', ')"
        "- **Licenses:** $(($access.Licenses -join ', ') ?? 'none')"
        ''
        'Anything beyond birthright access goes through the access request process.'
    )
    $script:JmlCounts.joiner++
}

function Invoke-JmlMover {
    param([hashtable]$Ctx, [hashtable]$Row, [hashtable]$Existing, [hashtable]$ByEmp)
    $upn = $Row.user_principal_name
    $oldDept = $Existing.department; $oldTitle = $Existing.jobTitle
    $access = Resolve-JmlTargetAccess -Mapping $Ctx.Mapping -Department $Row.department -JobTitle $Row.job_title

    $curEntra = @(Get-JmlEntraUserGroups -Ctx $Ctx -Upn $upn |
        Where-Object { Test-JmlManagedEntraGroup -Mapping $Ctx.Mapping -Group $_ })
    $curOkta = @(Get-JmlOktaUserGroups -Ctx $Ctx -Login $upn |
        Where-Object { Test-JmlManagedOktaGroup -Mapping $Ctx.Mapping -Group $_ })

    $addE = @($access.Entra | Where-Object { $_ -notin $curEntra })
    $remE = @($curEntra | Where-Object { $_ -notin $access.Entra })
    $addO = @($access.Okta | Where-Object { $_ -notin $curOkta })
    $remO = @($curOkta | Where-Object { $_ -notin $access.Okta })

    Invoke-JmlAction -System entra -Action 'user.update' -Target $upn -Detail @{
        before = @{ department = $oldDept; jobTitle = $oldTitle }
        after  = @{ department = $Row.department; jobTitle = $Row.job_title }
    } -Do { Set-JmlEntraUser -Ctx $Ctx -Upn $upn -Patch @{
            department = $Row.department; jobTitle = $Row.job_title } } | Out-Null

    if ($Row.manager_id -and $ByEmp.ContainsKey($Row.manager_id)) {
        $mgrUpn = $ByEmp[$Row.manager_id].user_principal_name
        Invoke-JmlAction -System entra -Action 'user.manager.set' -Target $upn `
            -Detail @{ manager = $mgrUpn } `
            -Do { Set-JmlEntraManager -Ctx $Ctx -Upn $upn -ManagerUpn $mgrUpn }.GetNewClosure() | Out-Null
    }
    foreach ($g in $remE) {
        $gLocal = $g
        Invoke-JmlAction -System entra -Action 'group.member.remove' -Target $upn `
            -Detail @{ group = $gLocal; reason = 'stale after move' } `
            -Do { Remove-JmlEntraGroupMember -Ctx $Ctx -Upn $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }
    foreach ($g in $addE) {
        $gLocal = $g
        Invoke-JmlAction -System entra -Action 'group.member.add' -Target $upn -Detail @{ group = $gLocal } `
            -Do { Add-JmlEntraGroupMember -Ctx $Ctx -Upn $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }
    Invoke-JmlAction -System okta -Action 'user.profile.update' -Target $upn `
        -Do { Set-JmlOktaProfile -Ctx $Ctx -Login $upn -Patch @{
            department = $Row.department; title = $Row.job_title } } | Out-Null
    foreach ($g in $remO) {
        $gLocal = $g
        Invoke-JmlAction -System okta -Action 'group.member.remove' -Target $upn `
            -Detail @{ group = $gLocal; reason = 'stale after move' } `
            -Do { Remove-JmlOktaGroupMember -Ctx $Ctx -Login $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }
    foreach ($g in $addO) {
        $gLocal = $g
        Invoke-JmlAction -System okta -Action 'group.member.add' -Target $upn -Detail @{ group = $gLocal } `
            -Do { Add-JmlOktaGroupMember -Ctx $Ctx -Login $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }

    Write-JmlAudit -System engine -Action 'mover.delta' -Target $upn -Result ok -Detail @{
        from = "$oldTitle, $oldDept"; to = "$($Row.job_title), $($Row.department)"
        entra_added = $addE; entra_removed = $remE; okta_added = $addO; okta_removed = $remO
    } | Out-Null
    Write-JmlNotification -Ctx $Ctx -Kind mover -Row $Row -BodyLines @(
        "# Access recalculated after role change: $($Row.display_name)"
        ''
        "- **From:** $oldTitle, $oldDept"
        "- **To:** $($Row.job_title), $($Row.department)"
        "- **Added:** $((($addE + $addO) -join ', ') ?? 'nothing')"
        "- **Removed (stale access):** $((($remE + $remO) -join ', ') ?? 'nothing')"
        ''
        'Removals are the point. A mover process that only adds access is how ten-year'
        "employees end up with five departments' worth of entitlements."
    )
    $script:JmlCounts.mover++
}

function Invoke-JmlLeaver {
    param([hashtable]$Ctx, [hashtable]$Row, [hashtable]$Existing, [hashtable]$ByEmp)
    $upn = $Row.user_principal_name
    $before = @{
        entra_enabled = $Existing.accountEnabled
        entra_groups  = @(Get-JmlEntraUserGroups -Ctx $Ctx -Upn $upn)
        okta_status   = (Get-JmlOktaUser -Ctx $Ctx -Login $upn).status
        okta_groups   = @(Get-JmlOktaUserGroups -Ctx $Ctx -Login $upn)
        licenses      = @(Get-JmlEntraLicenses -Ctx $Ctx -Upn $upn)
    }

    Invoke-JmlAction -System entra -Action 'user.disable' -Target $upn `
        -Do { Disable-JmlEntraUser -Ctx $Ctx -Upn $upn } | Out-Null
    Invoke-JmlAction -System entra -Action 'sessions.revoke' -Target $upn `
        -Detail @{ why = 'kills refresh tokens; access tokens die at natural expiry (~1h)' } `
        -Do { Revoke-JmlEntraSessions -Ctx $Ctx -Upn $upn } | Out-Null
    Invoke-JmlAction -System okta -Action 'sessions.clear' -Target $upn `
        -Do { Clear-JmlOktaSessions -Ctx $Ctx -Login $upn } | Out-Null
    Invoke-JmlAction -System okta -Action 'user.deactivate' -Target $upn `
        -Do { Disable-JmlOktaUser -Ctx $Ctx -Login $upn } | Out-Null

    foreach ($g in @($before.entra_groups | Where-Object { Test-JmlManagedEntraGroup -Mapping $Ctx.Mapping -Group $_ })) {
        $gLocal = $g
        Invoke-JmlAction -System entra -Action 'group.member.remove' -Target $upn `
            -Detail @{ group = $gLocal; reason = 'offboarding' } `
            -Do { Remove-JmlEntraGroupMember -Ctx $Ctx -Upn $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }
    foreach ($g in @($before.okta_groups | Where-Object { Test-JmlManagedOktaGroup -Mapping $Ctx.Mapping -Group $_ })) {
        $gLocal = $g
        Invoke-JmlAction -System okta -Action 'group.member.remove' -Target $upn `
            -Detail @{ group = $gLocal; reason = 'offboarding' } `
            -Do { Remove-JmlOktaGroupMember -Ctx $Ctx -Login $upn -Group $gLocal }.GetNewClosure() | Out-Null
    }
    Invoke-JmlAction -System entra -Action 'licenses.remove_all' -Target $upn `
        -Detail @{ note = 'license reclaim - also the cost-savings line item' } `
        -Do { Remove-JmlEntraAllLicenses -Ctx $Ctx -Upn $upn } | Out-Null
    Invoke-JmlAction -System entra -Action 'user.archive_flag' -Target $upn `
        -Detail @{ retention = '30 days disabled, then deletion per policy' } `
        -Do { Set-JmlEntraUser -Ctx $Ctx -Upn $upn -Patch @{ employeeType = 'ARCHIVED-PENDING-DELETION' } } | Out-Null

    $mgrUpn = $null
    if ($Row.manager_id -and $ByEmp.ContainsKey($Row.manager_id)) {
        $mgrUpn = $ByEmp[$Row.manager_id].user_principal_name
    }
    Write-JmlNotification -Ctx $Ctx -Kind leaver -Row $Row -BodyLines @(
        "# Offboarding executed: $($Row.display_name)"
        ''
        "- **Separation date:** $($Row.termination_date ?? 'per feed')"
        "- **Manager:** $($mgrUpn ?? 'n/a')"
        '- **Mailbox:** convert to shared + set auto-reply within 24h (Exchange admin follow-up)'
        '- **Access:** all managed groups removed, sessions revoked, account disabled in Entra and deactivated in Okta.'
    )

    # ---- offboarding evidence report (json + md, self-hashed) ----
    $after = @{
        entra_enabled        = (Get-JmlEntraUser -Ctx $Ctx -Upn $upn).accountEnabled
        entra_groups_managed = @(Get-JmlEntraUserGroups -Ctx $Ctx -Upn $upn |
            Where-Object { Test-JmlManagedEntraGroup -Mapping $Ctx.Mapping -Group $_ })
        okta_status          = (Get-JmlOktaUser -Ctx $Ctx -Login $upn).status
    }
    $edir = Join-Path $Ctx.OutDir 'evidence'
    New-Item -ItemType Directory -Path $edir -Force | Out-Null
    $actions = @($script:JmlAudit.Events | Where-Object { $_.target -eq $upn })
    $report = [ordered]@{
        report_type = 'offboarding-evidence'
        run_id      = $script:JmlAudit.RunId
        mode        = $script:JmlAudit.DryRun ? 'dry-run' : 'apply'
        subject     = @{
            upn = $upn; display_name = $Row.display_name; employee_id = $Row.employee_id
            department = $Row.department; job_title = $Row.job_title
            termination_date = $Row.termination_date
        }
        generated   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssK')
        before_state = $before
        actions      = $actions
        after_state  = $after
    }
    $json = $report | ConvertTo-Json -Depth 10
    $stem = "offboarding-$($upn.Split('@')[0])-$($script:JmlAudit.RunId)"
    Set-Content -Path (Join-Path $edir "$stem.json") -Value $json
    $sha = [BitConverter]::ToString(
        [System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($json))
    ).Replace('-', '').ToLower()

    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add("# Offboarding evidence: $($Row.display_name) ($upn)")
    $md.Add('')
    $md.Add("Run ``$($script:JmlAudit.RunId)`` | mode: **$($script:JmlAudit.DryRun ? 'DRY-RUN' : 'APPLY')** | generated $($report.generated)")
    $md.Add('')
    $md.Add('## Before')
    $md.Add("- Entra enabled: ``$($before.entra_enabled)`` | Okta status: ``$($before.okta_status)``")
    $md.Add("- Groups: $($before.entra_groups.Count) Entra, $($before.okta_groups.Count) Okta | Licenses: $(($before.licenses -join ', ') ?? 'none')")
    $md.Add('')
    $md.Add('## Actions executed')
    foreach ($a in $actions) {
        $grp = $a.detail.ContainsKey('group') ? " ($($a.detail.group))" : ''
        $md.Add("- [$($a.result)] ``$($a.system)`` $($a.action)$grp")
    }
    $md.Add('')
    $md.Add('## After')
    $md.Add("- Entra enabled: ``$($after.entra_enabled)`` | Okta status: ``$($after.okta_status)`` | managed groups remaining: $($after.entra_groups_managed.Count)")
    $md.Add('')
    $md.Add("Integrity: SHA-256 of the JSON evidence file: ``$sha``")
    Set-Content -Path (Join-Path $edir "$stem.md") -Value ($md -join "`n")

    Write-JmlAudit -System engine -Action 'evidence.report' -Target $upn -Result ok `
        -Detail @{ file = "$stem.json"; sha256 = $sha } | Out-Null
    $script:JmlCounts.leaver++
}
