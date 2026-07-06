<#
.SYNOPSIS
Generates the self-signed certificate for the JML app registration's
client-credential auth, cross-platform (Windows PKI or openssl).

.DESCRIPTION
Produces in ./certs/ (gitignored):
  jml-graph-client.pfx - private key + cert, used by the engine to sign assertions
  jml-graph-client.cer - public cert only, THIS is what you upload to the app
                         registration (Certificates & secrets > Certificates)

The PFX password is read interactively and never written anywhere. Set it in
the JML_PFX_PASSWORD environment variable before running the engine online.

Design note: self-signed is correct here. The cert is a client credential, not
a TLS server cert - Entra trusts it because you uploaded it to the app
registration, not because a CA signed it. In production I'd still prefer
issuing from an internal CA or storing in Azure Key Vault so rotation and
revocation are managed centrally; the 12-month validity below forces at least
an annual rotation.

.EXAMPLE
pwsh ./src/powershell/New-JmlAppCertificate.ps1
#>
[CmdletBinding()]
param(
    [string]$OutDir = './certs',
    [string]$SubjectName = 'CN=jml-lifecycle-engine',
    [int]$ValidMonths = 12
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$pfxPath = Join-Path $OutDir 'jml-graph-client.pfx'
$cerPath = Join-Path $OutDir 'jml-graph-client.cer'
$password = Read-Host -Prompt 'PFX password (will not be stored)' -AsSecureString

if ($IsWindows) {
    # Windows path: native PKI cmdlets, key born non-exportable-adjacent in CurrentUser\My
    $cert = New-SelfSignedCertificate -Subject $SubjectName `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyExportPolicy Exportable -KeySpec Signature -KeyLength 2048 `
        -KeyAlgorithm RSA -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddMonths($ValidMonths)
    Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $password | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    Write-Host "Thumbprint: $($cert.Thumbprint)"
}
else {
    # Linux/macOS path: openssl. Same artifacts, same trust model.
    $plain = [System.Net.NetworkCredential]::new('', $password).Password
    $keyTmp = Join-Path $OutDir 'jml-tmp.key'
    $crtTmp = Join-Path $OutDir 'jml-tmp.crt'
    & openssl req -x509 -newkey rsa:2048 -keyout $keyTmp -out $crtTmp `
        -days ($ValidMonths * 30) -nodes -subj "/$($SubjectName -replace '=','=' -replace 'CN','CN')" 2>$null
    & openssl pkcs12 -export -out $pfxPath -inkey $keyTmp -in $crtTmp -password "pass:$plain"
    Copy-Item $crtTmp $cerPath
    Remove-Item $keyTmp, $crtTmp
    $thumb = (& openssl x509 -in $cerPath -fingerprint -sha1 -noout) -replace '.*=', '' -replace ':', ''
    Write-Host "Thumbprint: $thumb"
}

Write-Host ""
Write-Host "Created:"
Write-Host "  $pfxPath  <- keep local, referenced by config.json, NEVER commit"
Write-Host "  $cerPath  <- upload this to the app registration (Certificates & secrets)"
Write-Host ""
Write-Host "Next: export JML_PFX_PASSWORD in your shell before running the engine online."
