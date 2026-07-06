<#
.SYNOPSIS
Offline self-test for the JWT client assertion builder - no tenant required.

.DESCRIPTION
Generates nothing itself; point it at any PFX (make a throwaway with openssl or
New-JmlAppCertificate.ps1). It builds an assertion with dummy tenant/client IDs,
then verifies locally what Entra would verify server-side:
  1. three base64url segments
  2. header carries alg RS256 + x5t matching the cert's SHA-1 DER thumbprint
  3. claims carry aud/iss/sub/jti/nbf/exp with a sane validity window
  4. the RS256 signature verifies against the cert's PUBLIC key

If this passes, the only remaining failure modes against the real token endpoint
are "wrong cert uploaded" and "wrong tenant/client ID" - which is exactly the
triage shortcut it exists to give you.

.EXAMPLE
openssl req -x509 -newkey rsa:2048 -keyout /tmp/t.key -out /tmp/t.crt -days 30 -nodes -subj "/CN=jml-test"
openssl pkcs12 -export -out /tmp/t.pfx -inkey /tmp/t.key -in /tmp/t.crt -password pass:testpw123
pwsh ./tools/Test-ClientAssertion.ps1 -PfxPath /tmp/t.pfx -PfxPassword testpw123 -CerPath /tmp/t.crt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PfxPath,
    [string]$PfxPassword = '',
    [Parameter(Mandatory)][string]$CerPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..' 'src' 'powershell' 'lib' 'Jml.Auth.ps1')

function ConvertFrom-B64Url([string]$s) {
    $s = $s.Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
    [Convert]::FromBase64String($s)
}

$jwt = New-JmlClientAssertion `
    -TenantId '00000000-0000-0000-0000-000000000000' `
    -ClientId '11111111-1111-1111-1111-111111111111' `
    -PfxPath $PfxPath -PfxPassword $PfxPassword

$parts = $jwt.Split('.')
$pass = $true
function Check([string]$name, [bool]$ok) {
    $script:pass = $script:pass -and $ok
    Write-Host ("  [{0}] {1}" -f ($ok ? 'PASS' : 'FAIL'), $name)
}

Write-Host "Assertion self-test against $PfxPath"
Check 'three JWT segments' ($parts.Count -eq 3)

$header = [Text.Encoding]::UTF8.GetString((ConvertFrom-B64Url $parts[0])) | ConvertFrom-Json
$claims = [Text.Encoding]::UTF8.GetString((ConvertFrom-B64Url $parts[1])) | ConvertFrom-Json
Check 'alg is RS256' ($header.alg -eq 'RS256')

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path $CerPath).Path)
$expectedX5t = [Convert]::ToBase64String(
    [System.Security.Cryptography.SHA1]::HashData($cert.RawData)
).TrimEnd('=').Replace('+', '-').Replace('/', '_')
Check 'x5t matches cert SHA-1 DER thumbprint (base64url)' ($header.x5t -eq $expectedX5t)

Check 'aud targets tenant token endpoint' ($claims.aud -like 'https://login.microsoftonline.com/*/oauth2/v2.0/token')
Check 'iss = sub = client id' (($claims.iss -eq $claims.sub) -and ($claims.iss -eq '11111111-1111-1111-1111-111111111111'))
Check 'jti present' (-not [string]::IsNullOrEmpty($claims.jti))
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
Check 'validity window sane (nbf<=now<exp<=now+11m)' (($claims.nbf -le $now) -and ($claims.exp -gt $now) -and ($claims.exp -le $now + 660))

$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
$sigValid = $rsa.VerifyData(
    [Text.Encoding]::UTF8.GetBytes($parts[0] + '.' + $parts[1]),
    (ConvertFrom-B64Url $parts[2]),
    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
Check 'RS256 signature verifies against public cert' $sigValid

Write-Host ($pass ? 'ALL CHECKS PASSED' : 'FAILURES PRESENT')
exit ($pass ? 0 : 1)
