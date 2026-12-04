$ErrorActionPreference = 'Continue'
# start-ssh-tunnel.ps1 -- anchor A supervisor for a self-healing reverse-SSH tunnel.
#
# Runs ON the NAT'd Windows host (no admin required). It dials OUT to a relay and
# opens a reverse port there:
#
#   host 127.0.0.1:<TargetPort>  --ssh -N -R <ReversePort>-->  <RelayHost>:<RelayPort>
#   on the relay side: 127.0.0.1:<ReversePort> reaches this host's portable sshd
#
# Retry backoff and log trimming live in tunnel-common.ps1. A missing common file
# is fatal on purpose: without Get-NextDelay the loop would spin at zero interval.

# ---- configuration (anchor A) ----
$RelayHost   = 'RELAY_HOST_OR_IP'      # anchor A endpoint (relay or router address)
$RelayPort   = 18022                   # anchor A port on the relay side
$RelayUser   = 'tunnel'                # restricted relay account (port forwarding only)
$ReversePort = 13401                   # loopback port opened on the relay
$TargetPort  = 19022                   # local portable sshd port on this host
$KeyFile     = Join-Path $env:USERPROFILE '.ssh\id_ed25519_tunnel'
$KnownHosts  = Join-Path $env:USERPROFILE '.ssh\known_hosts.tunnel'
# -----------------------------------

$_common = Join-Path $PSScriptRoot 'tunnel-common.ps1'
if (-not (Test-Path -LiteralPath $_common)) {
    Add-Content -LiteralPath (Join-Path $env:USERPROFILE 'ssh-tunnel.err') -Value (
        '{0} [FATAL] tunnel-common.ps1 missing, supervisor not started' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    exit 1
}
. $_common

$Log     = Join-Path $env:USERPROFILE 'ssh-tunnel.err'
$PidFile = Join-Path $env:USERPROFILE 'ssh-tunnel.pid'

$old = $null
if (Test-Path -LiteralPath $PidFile) { $old = (Get-Content -LiteralPath $PidFile -First 1) }
if ($old -and ($old -ne "$PID")) {
    $p = Get-Process -Id ([int]$old) -ErrorAction SilentlyContinue
    if ($p -and ($p.ProcessName -match '^(powershell|pwsh)$')) { exit 0 }
}
Set-Content -LiteralPath $PidFile -Value $PID -Encoding ascii
Initialize-TunnelLog -Path $Log

$sshArgs = @(
    '-N'
    '-R', ('{0}:127.0.0.1:{1}' -f $ReversePort, $TargetPort)
    '-p', [string]$RelayPort
    '-i', $KeyFile
    '-o', 'BatchMode=yes'
    '-o', 'ConnectTimeout=10'
    '-o', 'ExitOnForwardFailure=yes'
    '-o', 'ServerAliveInterval=30'
    '-o', 'ServerAliveCountMax=3'
    '-o', 'StrictHostKeyChecking=yes'
    '-o', ('UserKnownHostsFile={0}' -f $KnownHosts)
    ('{0}@{1}' -f $RelayUser, $RelayHost)
)

$fail = 0
while ($true) {
    $tmp = Join-Path $env:TEMP ("ssh-tun-{0}-{1}.err" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6))
    $t0 = Get-Date
    & "$env:SystemRoot\System32\OpenSSH\ssh.exe" @sshArgs 2> $tmp
    $code = $LASTEXITCODE
    $ran = ((Get-Date) - $t0).TotalSeconds

    if (Test-Path -LiteralPath $tmp) {
        $err = Get-Content -LiteralPath $tmp -Raw -Encoding UTF8
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        if ($err) { [void](Write-TunnelErr -Path $Log -Text $err) }
    }

    if ($ran -ge $script:HealthyAfterSec) {
        if ($fail -gt 0) { Write-TunnelLog -Path $Log -Message ('tunnel recovered (ran {0}s) then exited, code={1}' -f [int]$ran, $code) }
        $fail = 0
        Clear-TunnelErr
    } else {
        $fail++
    }

    $delay = Get-NextDelay -FailStreak $fail
    $lvl = if ($fail -eq 0) { 'INFO' } else { 'WARN' }
    Write-TunnelLog -Path $Log -Level $lvl `
        -Message ('SSH forward exited code={0} after {1}s | fail={2} | retry in {3}s' -f $code, [int]$ran, $fail, $delay)
    Start-Sleep -Seconds $delay
}
