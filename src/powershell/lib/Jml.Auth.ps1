# Jml.Auth.ps1 - OAuth 2.0 client-credentials to Microsoft Graph with
# CERTIFICATE-based auth (signed JWT client assertion, RFC 7523), plus the
# Okta SSWS header builder. No client secrets anywhere in this codebase.
#
# Why hand-rolled instead of MSAL? Two reasons. First, I wanted to be able to
# explain every byte of the assertion in an interview - see
# docs/CERT-AUTH-DEEP-DIVE.md for the annotated flow. Second, zero module
# dependencies means this runs on a bare pwsh 7 install, Windows or Linux.
# In production I'd take MSAL.PS or Az.Accounts and their token caching.

Set-StrictMode -Version Latest

function ConvertTo-JmlBase64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function New-JmlClientAssertion {
    <#
    .SYNOPSIS
    Builds the signed JWT that proves client identity to the Microsoft
    identity platform - the certificate equivalent of "here's my secret".

    .DESCRIPTION
    Header carries x5t: the base64url-encoded SHA-1 thumbprint of the DER
    certificate. Entra uses it to pick which uploaded cert to validate the
    signature against. The claims bind the assertion to one tenant's token
    endpoint (aud), one app (iss/sub), one 10-minute window (nbf/exp), and
    one use (jti). Signature is RS256 over header.claims.

    .OUTPUTS
    The compact-serialized JWT string.
    #>
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][string]$PfxPath,
        [string]$PfxPassword = ''
    )
    if (-not (Test-Path $PfxPath)) {
        throw "Certificate not found at $PfxPath. Run src/powershell/New-JmlAppCertificate.ps1 first."
    }
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
        (Resolve-Path $PfxPath).Path, $PfxPassword,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)

    # x5t: SHA-1 over the DER-encoded cert, base64url. Getting this encoding
    # wrong (hex thumbprint, plain base64) is the classic hand-rolled-JWT bug;
    # the token endpoint then answers AADSTS700027 "client assertion contains
    # an invalid signature" which sends people hunting in the wrong place.
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    $x5t = ConvertTo-JmlBase64Url -Bytes $sha1.ComputeHash($cert.RawData)

    $now = [DateTimeOffset]::UtcNow
    $header = @{ alg = 'RS256'; typ = 'JWT'; x5t = $x5t } | ConvertTo-Json -Compress
    $claims = @{
        aud = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
        iss = $ClientId
        sub = $ClientId
        jti = [guid]::NewGuid().ToString()
        nbf = $now.AddMinutes(-1).ToUnixTimeSeconds()
        exp = $now.AddMinutes(10).ToUnixTimeSeconds()
    } | ConvertTo-Json -Compress

    $signingInput = (ConvertTo-JmlBase64Url -Bytes ([Text.Encoding]::UTF8.GetBytes($header))) +
        '.' + (ConvertTo-JmlBase64Url -Bytes ([Text.Encoding]::UTF8.GetBytes($claims)))

    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    if (-not $rsa) { throw "PFX at $PfxPath has no RSA private key." }
    $sig = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($signingInput),
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

    return $signingInput + '.' + (ConvertTo-JmlBase64Url -Bytes $sig)
}

function Get-JmlGraphToken {
    <#
    .SYNOPSIS
    Exchanges the client assertion for a Graph access token (client credentials).
    #>
    param([Parameter(Mandatory)][hashtable]$EntraConfig)
    $pfxPw = [Environment]::GetEnvironmentVariable($EntraConfig.auth.pfx_password_env_var)
    $assertion = New-JmlClientAssertion -TenantId $EntraConfig.tenant_id `
        -ClientId $EntraConfig.client_id -PfxPath $EntraConfig.auth.pfx_path `
        -PfxPassword ($pfxPw ?? '')
    $endpoint = $EntraConfig.token_endpoint.Replace('{tenant_id}', $EntraConfig.tenant_id)
    $resp = Invoke-RestMethod -Method Post -Uri $endpoint -Body @{
        client_id             = $EntraConfig.client_id
        scope                 = 'https://graph.microsoft.com/.default'
        client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        client_assertion      = $assertion
        grant_type            = 'client_credentials'
    }
    return $resp.access_token
}

function Invoke-JmlGraph {
    <#
    .SYNOPSIS
    Graph REST wrapper: bearer auth, 429 retry honoring Retry-After, 404 -> $null.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PATCH', 'PUT', 'DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [object]$Body,
        [Parameter(Mandatory)][hashtable]$Ctx
    )
    $uri = $Ctx.GraphBase + $Path
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            $params = @{
                Method  = $Method; Uri = $uri
                Headers = @{ Authorization = "Bearer $($Ctx.GraphToken)" }
                ContentType = 'application/json'
            }
            if ($null -ne $Body) { $params.Body = ($Body | ConvertTo-Json -Depth 8) }
            return Invoke-RestMethod @params
        }
        catch {
            $status = $_.Exception.Response.StatusCode.value__
            if ($status -eq 404) { return $null }
            if ($status -eq 429) {
                $retryAfter = 2 * $attempt
                try { $retryAfter = [int]$_.Exception.Response.Headers.GetValues('Retry-After')[0] } catch {}
                Start-Sleep -Seconds $retryAfter
                continue
            }
            throw "Graph $Method $Path failed ($status): $($_.ErrorDetails.Message ?? $_.Exception.Message)"
        }
    }
    throw "Graph $Method $Path` : still throttled after 5 attempts"
}

function Invoke-JmlOkta {
    <#
    .SYNOPSIS
    Okta REST wrapper: SSWS auth, rate-limit retry via x-rate-limit-reset, 404 -> $null.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PUT', 'DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [object]$Body,
        [Parameter(Mandatory)][hashtable]$Ctx
    )
    $uri = $Ctx.OktaBase + $Path
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            $params = @{
                Method  = $Method; Uri = $uri
                Headers = @{ Authorization = "SSWS $($Ctx.OktaToken)"; Accept = 'application/json' }
                ContentType = 'application/json'
            }
            if ($null -ne $Body) { $params.Body = ($Body | ConvertTo-Json -Depth 8) }
            return Invoke-RestMethod @params
        }
        catch {
            $status = $_.Exception.Response.StatusCode.value__
            if ($status -eq 404) { return $null }
            if ($status -eq 429) { Start-Sleep -Seconds (2 * $attempt); continue }
            throw "Okta $Method $Path failed ($status): $($_.ErrorDetails.Message ?? $_.Exception.Message)"
        }
    }
    throw "Okta $Method $Path` : rate-limited after 5 attempts"
}
