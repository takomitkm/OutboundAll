# OutboundAll v2 hosted-install bootstrap.
#
# Usage (one line on the target machine):
#   & ([scriptblock]::Create((irm https://HOST/install.ps1))) -Token ONE_TIME_TOKEN
#
# This bootstrap never executes the hosted payload before the release manifest
# has been validated by the product's Go verifier (installer.VerifyRelease):
#   1. HTTPS fetch of manifest.json
#   2. HTTPS fetch of the manifest's payload URL
#   3. `OutboundAll v2 release verify --manifest ... --payload ... --trusted-signer ...`
#      (one or more pinned signers; old+new during rotation overlap)
#   4. only if exit code 0, execute the verified PowerShell payload.
#
# The trusted signers are pins supplied by the operator; a manifest cannot
# choose its own trust anchor. The one-time enrollment token is passed to the
# payload only at execution time and is never written to logs or temp files.
param(
    [Parameter(Mandatory = $true)][string]$ManifestUrl,
    [Parameter(Mandatory = $true)][string]$OutboundAll,
    [Parameter(Mandatory = $true)][string[]]$TrustedSigner,
    [string]$Token = '',
    [switch]$SkipCertificateCheck
)
$ErrorActionPreference = 'Stop'

function Assert-Https([string]$value, [string]$name) {
    if ([string]::IsNullOrWhiteSpace($value) -or $value -notmatch '^https://') {
        throw "$name must be an HTTPS URL"
    }
}

function Invoke-Download([string]$uri, [string]$outFile) {
    $params = @{ Uri = $uri; OutFile = $outFile; UseBasicParsing = $true }
    if ($SkipCertificateCheck) { $params.SkipCertificateCheck = $true }
    Invoke-WebRequest @params | Out-Null
}

if (-not (Test-Path -LiteralPath $OutboundAll -PathType Leaf)) {
    throw "OutboundAll binary not found: $OutboundAll"
}
Assert-Https $ManifestUrl 'ManifestUrl'

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('outboundall-bootstrap-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir | Out-Null
try {
    $manifestPath = Join-Path $tempDir 'manifest.json'
    $payloadPath = Join-Path $tempDir 'install-payload.ps1'
    Invoke-Download $ManifestUrl $manifestPath
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Https ([string]$manifest.url) 'manifest payload URL'
    if ([string]$manifest.sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
        [string]$manifest.signer -notmatch '^[0-9a-fA-F]{64}$' -or
        [string]$manifest.signature -notmatch '^[0-9a-fA-F]{128}$' -or
        [string]::IsNullOrWhiteSpace([string]$manifest.expires_at)) {
        throw 'manifest is missing required release fields'
    }
    Invoke-Download ([string]$manifest.url) $payloadPath

    # The product verifier is the only code that decides whether the payload
    # may run: pinned signer set -> signature -> exact SHA-256, then exit 0.
    # Multiple signers allow a key-rotation overlap window; each key is passed
    # as a separate --trusted-signer flag and the manifest must match one.
    $signers = @()
    foreach ($raw in $TrustedSigner) {
        foreach ($key in ($raw -split ',')) {
            if (-not [string]::IsNullOrWhiteSpace($key)) { $signers += $key.Trim() }
        }
    }
    if ($signers.Count -eq 0) { throw 'at least one trusted signer is required' }
    $verifyArgs = @('v2', 'release', 'verify', '--manifest', $manifestPath, '--payload', $payloadPath)
    foreach ($key in $signers) { $verifyArgs += @('--trusted-signer', $key) }
    & $OutboundAll @verifyArgs
    if ($LASTEXITCODE -ne 0) {
        throw "release verification failed (exit $LASTEXITCODE)"
    }
    Write-Host 'BOOTSTRAP VERIFIED'

    if ($Token -ne '') {
        & $payloadPath -Token $Token
    } else {
        & $payloadPath
    }
    if ($LASTEXITCODE -ne $null -and $LASTEXITCODE -ne 0) {
        throw "installer payload failed (exit $LASTEXITCODE)"
    }
} finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
