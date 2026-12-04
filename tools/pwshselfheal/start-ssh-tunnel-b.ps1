$ErrorActionPreference = 'Continue'
# start-ssh-tunnel-b.ps1 -- anchor B supervisor (same engine as anchor A).
#
# Anchor A (start-ssh-tunnel.ps1) dials relay A; this file dials relay B.
# Both use the same reverse port because they bind it on different machines,
# so the dial-back port on either relay is the same well-known number.
# Separate log, separate pidfile, same retry policy as anchor A.

# ---- configuration (anchor B) ----
$RelayHost   = 'RELAY_HOST_OR_IP'      # anchor B endpoint
$RelayPort   = 18222                   # anchor B port on the relay side
$RelayUser   = 'tunnel'                # restricted relay account
$ReversePort = 13401                   # loopback port opened on the relay
$TargetPort  = 19022                   # local portable sshd port
$KeyFile     = Join-Path $env:USERPROFILE '.ssh\id_ed25519_tunnel'
$KnownHosts  = Join-Path $env:USERPROFILE '.ssh\known_hosts.anchorB'
# -----------------------------------

. (Join-Path $PSScriptRoot 'tunnel-common.ps1')

$Log     = Join-Path $env:USERPROFILE 'ssh-tunnel-anchorB.err'
$PidFile = Join-Path $env:USERPROFILE 'ssh-tunnel-anchorB.pid'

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
    $tmp = Join-Path $env:TEMP ("ssh-tun-b-{0}-{1}.err" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6))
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
        if ($fail -gt 0) { Write-TunnelLog -Path $Log -Message ('anchor B recovered after {0}s, code={1}' -f [int]$ran, $code) }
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
