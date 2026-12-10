<#
.SYNOPSIS
OutboundAll one-command node installer. No admin, no SSH knowledge required.

.DESCRIPTION
When served by the Relay invite server, the URL carries a one-time token and
invite id. This script downloads the pinned public release binary, verifies
its SHA-256 against the pinned checksum published with this script, installs it
into the current user's LOCALAPPDATA, and runs `node install --base-url ...`
which performs enrollment, port allocation, sshd setup and user-level autostart.

Never pipe an unverified remote script into iex in production: this script is
served by the token-gated Relay invite endpoint over TLS and carries pinned
release metadata. The binary itself is always hash-verified before execution.
#>

param(
    [string]$BaseUrl = '__BASE_URL__',
    [string]$Token = '__TOKEN__',
    [string]$Invite = '__INVITE__',
    [string]$VersionOverride = '',
    [string]$Arch = ''
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# --- pinned release metadata (updated with each official release) -----------
# The SHA-256 below is the pinned official checksum for the release binary.
# It is intentionally NOT the string "latest": an unpinned value is a hard error.
$Version = 'v1.0.0'
$BinaryName = 'OutboundAll-windows-amd64.exe'
$BinarySha256 = '0000000000000000000000000000000000000000000000000000000000000000' # injected by release workflow from SHA256SUMS
$ReleaseBase = "https://github.com/takomitkm/OutboundAll/releases/download/$Version"

if ($VersionOverride) { $Version = $VersionOverride }
if (-not $Arch) { $Arch = if ([Environment]::Is64BitOperatingSystem) { 'amd64' } else { '386' } }
if ($Arch -eq 'amd64') {
    $BinaryName = 'OutboundAll-windows-amd64.exe'
} elseif ($Arch -eq 'arm64') {
    $BinaryName = 'OutboundAll-windows-arm64.exe'
} else {
    throw "Unsupported architecture: $Arch (only amd64/arm64 are published)"
}

if (-not $Token -or -not $Invite) {
    Write-Error "OutboundAll install link is missing token or invite. Ask the relay administrator for a fresh invite."
    exit 1
}
if (-not $BaseUrl) { $BaseUrl = 'https://127.0.0.1:18080' }

$local = Join-Path $env:LOCALAPPDATA 'OutboundAll'
$binDir = Join-Path $local 'bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$exe = Join-Path $binDir 'OutboundAll.exe'

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

if (-not (Test-Path -LiteralPath $exe)) {
    $url = "$ReleaseBase/$BinaryName"
    $tmp = Join-Path $env:TEMP ("OutboundAll-" + [guid]::NewGuid().ToString('N') + ".exe")
    try {
        Write-Host "Downloading OutboundAll $Version ..."
        $wc = New-Object System.Net.WebClient
        $wc.DownloadFile($url, $tmp)
        if ($BinarySha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw "Installer was published without a pinned SHA-256. Refusing to execute an unverified binary."
        }
        $got = Get-Sha256 $tmp
        if ($got -ne $BinarySha256.ToLowerInvariant()) {
            throw "SHA-256 mismatch for $BinaryName (got $got, expected $BinarySha256). Refusing to run."
        }
        Move-Item -LiteralPath $tmp -Destination $exe -Force
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
} else {
    $got = Get-Sha256 $exe
    if ($got -ne $BinarySha256.ToLowerInvariant()) {
        throw "Existing OutboundAll.exe hash mismatch ($got). Refusing to run a modified binary."
    }
}

Write-Host "Installing node (no admin, no SSH setup) ..."
& $exe node install --base-url $BaseUrl --invite $Invite --token $Token --mode persistent
if ($LASTEXITCODE -ne 0) {
    Write-Error "OutboundAll node install failed (exit $LASTEXITCODE). Ask the relay administrator to check the invite and relay logs."
    exit $LASTEXITCODE
}

Write-Host ''
Write-Host 'OutboundAll installed successfully.'
Write-Host ''
& $exe node status
