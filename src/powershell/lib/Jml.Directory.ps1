# Jml.Directory.ps1 - directory operations against Entra ID + Okta.
# Every function takes -Ctx (built by the engine) and works in BOTH modes:
#   offline: reads/writes the in-memory mock state ($Ctx.Mock)
#   online:  calls Graph / Okta via the wrappers in Jml.Auth.ps1
# Mutations check $Ctx.Apply - in dry-run these functions are never reached
# for writes (Invoke-JmlAction short-circuits), but the guard stays as a
# second line of defense. Belt and suspenders is the right posture for
# anything that can disable an account.

Set-StrictMode -Version Latest

# ---------- Entra: reads ----------
function Get-JmlEntraUser {
    param([hashtable]$Ctx, [string]$Upn)
    if ($Ctx.Offline) {
        if ($Ctx.Mock.entra.users.ContainsKey($Upn)) { return $Ctx.Mock.entra.users[$Upn] }
        return $null
    }
    Invoke-JmlGraph -Method GET -Ctx $Ctx -Path ("/users/$Upn" +
        '?$select=id,displayName,userPrincipalName,employeeId,department,jobTitle,accountEnabled')
}

function Get-JmlEntraUserGroups {
    param([hashtable]$Ctx, [string]$Upn)
    if ($Ctx.Offline) {
        return @($Ctx.Mock.entra.groups.Keys | Where-Object {
                $Ctx.Mock.entra.groups[$_].members -contains $Upn } | Sort-Object)
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    if (-not $u) { return @() }
    $r = Invoke-JmlGraph -Method GET -Ctx $Ctx -Path "/users/$($u.id)/memberOf?`$select=displayName"
    return @($r.value | ForEach-Object { $_.displayName } | Where-Object { $_ } | Sort-Object)
}

function Test-JmlEntraGroupExists {
    param([hashtable]$Ctx, [string]$Group)
    if ($Ctx.Offline) { return $Ctx.Mock.entra.groups.ContainsKey($Group) }
    $r = Invoke-JmlGraph -Method GET -Ctx $Ctx -Path "/groups?`$filter=displayName eq '$Group'&`$select=id"
    return ($null -ne $r -and @($r.value).Count -gt 0)
}

function Get-JmlEntraGroupId {
    param([hashtable]$Ctx, [string]$Group)
    if ($Ctx.Offline) { return $Ctx.Mock.entra.groups[$Group].id }
    $r = Invoke-JmlGraph -Method GET -Ctx $Ctx -Path "/groups?`$filter=displayName eq '$Group'&`$select=id"
    return @($r.value)[0].id
}

function Get-JmlEntraLicenses {
    param([hashtable]$Ctx, [string]$Upn)
    if ($Ctx.Offline) {
        $u = $Ctx.Mock.entra.users[$Upn]
        if ($u.ContainsKey('licenses')) { return @($u.licenses) }
        return @()
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    $r = Invoke-JmlGraph -Method GET -Ctx $Ctx -Path "/users/$($u.id)/licenseDetails"
    return @($r.value | ForEach-Object { $_.skuPartNumber })
}

# ---------- Entra: writes ----------
function New-JmlEntraUser {
    param([hashtable]$Ctx, [hashtable]$Row)
    $upn = $Row.user_principal_name
    if ($Ctx.Offline) {
        if ($Ctx.Apply) {
            $Ctx.Mock.entra.users[$upn] = @{
                id = [guid]::NewGuid().ToString(); displayName = $Row.display_name
                userPrincipalName = $upn; employeeId = $Row.employee_id
                department = $Row.department; jobTitle = $Row.job_title
                accountEnabled = $true; usageLocation = 'US'
                managerUpn = $null; licenses = @(); sessionsRevokedAt = $null
            }
        }
        return
    }
    $body = @{
        accountEnabled    = $true
        displayName       = $Row.display_name
        mailNickname      = $upn.Split('@')[0]
        userPrincipalName = $upn
        employeeId        = $Row.employee_id
        department        = $Row.department
        jobTitle          = $Row.job_title
        usageLocation     = $Ctx.Config.entra.usage_location
        passwordProfile   = @{
            forceChangePasswordNextSignIn = $true
            password                      = (New-JmlInitialPassword -Length $Ctx.Config.engine.initial_password_length)
        }
    }
    Invoke-JmlGraph -Method POST -Ctx $Ctx -Path '/users' -Body $body
}

function Set-JmlEntraUser {
    param([hashtable]$Ctx, [string]$Upn, [hashtable]$Patch)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) { foreach ($k in $Patch.Keys) { $Ctx.Mock.entra.users[$Upn][$k] = $Patch[$k] } }
        return
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    Invoke-JmlGraph -Method PATCH -Ctx $Ctx -Path "/users/$($u.id)" -Body $Patch
}

function Set-JmlEntraManager {
    param([hashtable]$Ctx, [string]$Upn, [string]$ManagerUpn)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) { $Ctx.Mock.entra.users[$Upn].managerUpn = $ManagerUpn }
        return
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    $m = Get-JmlEntraUser -Ctx $Ctx -Upn $ManagerUpn
    if ($m) {
        Invoke-JmlGraph -Method PUT -Ctx $Ctx -Path "/users/$($u.id)/manager/`$ref" `
            -Body @{ '@odata.id' = "$($Ctx.GraphBase)/users/$($m.id)" }
    }
}

function Disable-JmlEntraUser {
    param([hashtable]$Ctx, [string]$Upn)
    Set-JmlEntraUser -Ctx $Ctx -Upn $Upn -Patch @{ accountEnabled = $false }
}

function Revoke-JmlEntraSessions {
    param([hashtable]$Ctx, [string]$Upn)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) {
            $Ctx.Mock.entra.users[$Upn].sessionsRevokedAt =
                (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssK')
        }
        return
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    Invoke-JmlGraph -Method POST -Ctx $Ctx -Path "/users/$($u.id)/revokeSignInSessions" -Body @{}
}

function Add-JmlEntraGroupMember {
    param([hashtable]$Ctx, [string]$Upn, [string]$Group)
    if ($Ctx.Offline) {
        if ($Ctx.Apply -and ($Ctx.Mock.entra.groups[$Group].members -notcontains $Upn)) {
            $Ctx.Mock.entra.groups[$Group].members += $Upn
        }
        return
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    $gid = Get-JmlEntraGroupId -Ctx $Ctx -Group $Group
    Invoke-JmlGraph -Method POST -Ctx $Ctx -Path "/groups/$gid/members/`$ref" `
        -Body @{ '@odata.id' = "$($Ctx.GraphBase)/directoryObjects/$($u.id)" }
}

function Remove-JmlEntraGroupMember {
    param([hashtable]$Ctx, [string]$Upn, [string]$Group)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) {
            $Ctx.Mock.entra.groups[$Group].members =
                @($Ctx.Mock.entra.groups[$Group].members | Where-Object { $_ -ne $Upn })
        }
        return
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    $gid = Get-JmlEntraGroupId -Ctx $Ctx -Group $Group
    Invoke-JmlGraph -Method DELETE -Ctx $Ctx -Path "/groups/$gid/members/$($u.id)/`$ref"
}

function Add-JmlEntraLicense {
    param([hashtable]$Ctx, [string]$Upn, [string]$SkuPart)
    if ($Ctx.Offline) {
        if ($Ctx.Apply -and ($Ctx.Mock.entra.users[$Upn].licenses -notcontains $SkuPart)) {
            $Ctx.Mock.entra.users[$Upn].licenses += $SkuPart
        }
        return
    }
    $skus = Invoke-JmlGraph -Method GET -Ctx $Ctx -Path '/subscribedSkus'
    $sku = @($skus.value) | Where-Object { $_.skuPartNumber -eq $SkuPart } | Select-Object -First 1
    if (-not $sku) {
        # Free/dev tenants rarely carry paid SKUs. Soft-fail with a precise
        # message rather than exploding the whole joiner.
        throw "SKU $SkuPart not subscribed in this tenant (expected on free tenants; " +
        "license assignment is a no-op there)"
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    Invoke-JmlGraph -Method POST -Ctx $Ctx -Path "/users/$($u.id)/assignLicense" `
        -Body @{ addLicenses = @(@{ skuId = $sku.skuId }); removeLicenses = @() }
}

function Remove-JmlEntraAllLicenses {
    param([hashtable]$Ctx, [string]$Upn)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) { $Ctx.Mock.entra.users[$Upn].licenses = @() }
        return
    }
    $u = Get-JmlEntraUser -Ctx $Ctx -Upn $Upn
    $det = Invoke-JmlGraph -Method GET -Ctx $Ctx -Path "/users/$($u.id)/licenseDetails"
    $ids = @($det.value | ForEach-Object { $_.skuId })
    if ($ids.Count -gt 0) {
        Invoke-JmlGraph -Method POST -Ctx $Ctx -Path "/users/$($u.id)/assignLicense" `
            -Body @{ addLicenses = @(); removeLicenses = $ids }
    }
}

# ---------- Okta ----------
function Get-JmlOktaUser {
    param([hashtable]$Ctx, [string]$Login)
    if ($Ctx.Offline) {
        if ($Ctx.Mock.okta.users.ContainsKey($Login)) { return $Ctx.Mock.okta.users[$Login] }
        return $null
    }
    Invoke-JmlOkta -Method GET -Ctx $Ctx -Path "/users/$Login"
}

function Get-JmlOktaUserGroups {
    param([hashtable]$Ctx, [string]$Login)
    if ($Ctx.Offline) {
        return @($Ctx.Mock.okta.groups.Keys | Where-Object {
                $Ctx.Mock.okta.groups[$_].members -contains $Login } | Sort-Object)
    }
    $u = Get-JmlOktaUser -Ctx $Ctx -Login $Login
    if (-not $u) { return @() }
    $r = Invoke-JmlOkta -Method GET -Ctx $Ctx -Path "/users/$($u.id)/groups"
    return @($r | Where-Object { $_.type -eq 'OKTA_GROUP' } |
            ForEach-Object { $_.profile.name } | Sort-Object)
}

function Test-JmlOktaGroupExists {
    param([hashtable]$Ctx, [string]$Group)
    if ($Ctx.Offline) { return $Ctx.Mock.okta.groups.ContainsKey($Group) }
    return ($null -ne (Get-JmlOktaGroupId -Ctx $Ctx -Group $Group))
}

function Get-JmlOktaGroupId {
    param([hashtable]$Ctx, [string]$Group)
    if ($Ctx.Offline) { return $Ctx.Mock.okta.groups[$Group].id }
    $r = Invoke-JmlOkta -Method GET -Ctx $Ctx -Path "/groups?q=$Group&limit=10"
    return @($r | Where-Object { $_.profile.name -eq $Group } | Select-Object -First 1).id
}

function New-JmlOktaUser {
    param([hashtable]$Ctx, [hashtable]$Row)
    $login = $Row.user_principal_name
    if ($Ctx.Offline) {
        if ($Ctx.Apply) {
            $Ctx.Mock.okta.users[$login] = @{
                id = '00u' + [guid]::NewGuid().ToString('N').Substring(0, 17)
                status = 'ACTIVE'
                profile = @{
                    login = $login; email = $login
                    firstName = $Row.first_name; lastName = $Row.last_name
                    department = $Row.department; title = $Row.job_title
                    employeeNumber = $Row.employee_id
                }
            }
        }
        return
    }
    Invoke-JmlOkta -Method POST -Ctx $Ctx -Path '/users?activate=true' -Body @{
        profile = @{
            login = $login; email = $login
            firstName = $Row.first_name; lastName = $Row.last_name
            department = $Row.department; title = $Row.job_title
            employeeNumber = $Row.employee_id
        }
    }
}

function Set-JmlOktaProfile {
    param([hashtable]$Ctx, [string]$Login, [hashtable]$Patch)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) { foreach ($k in $Patch.Keys) { $Ctx.Mock.okta.users[$Login].profile[$k] = $Patch[$k] } }
        return
    }
    Invoke-JmlOkta -Method POST -Ctx $Ctx -Path "/users/$Login" -Body @{ profile = $Patch }
}

function Disable-JmlOktaUser {
    param([hashtable]$Ctx, [string]$Login)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) { $Ctx.Mock.okta.users[$Login].status = 'DEPROVISIONED' }
        return
    }
    Invoke-JmlOkta -Method POST -Ctx $Ctx -Path "/users/$Login/lifecycle/deactivate?sendEmail=false"
}

function Clear-JmlOktaSessions {
    param([hashtable]$Ctx, [string]$Login)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) {
            $Ctx.Mock.okta.users[$Login].sessionsClearedAt =
                (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssK')
        }
        return
    }
    $u = Get-JmlOktaUser -Ctx $Ctx -Login $Login
    if ($u) { Invoke-JmlOkta -Method DELETE -Ctx $Ctx -Path "/users/$($u.id)/sessions" }
}

function Add-JmlOktaGroupMember {
    param([hashtable]$Ctx, [string]$Login, [string]$Group)
    if ($Ctx.Offline) {
        if ($Ctx.Apply -and ($Ctx.Mock.okta.groups[$Group].members -notcontains $Login)) {
            $Ctx.Mock.okta.groups[$Group].members += $Login
        }
        return
    }
    $u = Get-JmlOktaUser -Ctx $Ctx -Login $Login
    $gid = Get-JmlOktaGroupId -Ctx $Ctx -Group $Group
    Invoke-JmlOkta -Method PUT -Ctx $Ctx -Path "/groups/$gid/users/$($u.id)"
}

function Remove-JmlOktaGroupMember {
    param([hashtable]$Ctx, [string]$Login, [string]$Group)
    if ($Ctx.Offline) {
        if ($Ctx.Apply) {
            $Ctx.Mock.okta.groups[$Group].members =
                @($Ctx.Mock.okta.groups[$Group].members | Where-Object { $_ -ne $Login })
        }
        return
    }
    $u = Get-JmlOktaUser -Ctx $Ctx -Login $Login
    $gid = Get-JmlOktaGroupId -Ctx $Ctx -Group $Group
    Invoke-JmlOkta -Method DELETE -Ctx $Ctx -Path "/groups/$gid/users/$($u.id)"
}
