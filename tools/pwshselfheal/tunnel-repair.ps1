# tunnel-repair.ps1 -- self-heal BOTH reverse-SSH anchors on a Windows host.
# No admin rights needed.
#
#   anchor A  host -> RELAY_HOST:18022 -> relay loopback 127.0.0.1:13401
#   anchor B  host -> RELAY_HOST:18222 -> second relay loopback 127.0.0.1:13401
#
# Either anchor alone is enough to get in; this script keeps both alive.
# If the guest sshd (19022) is down (tunnels have nothing to forward to), it is
# started from sshserver-<user>.lnk before the anchors are checked.
# Every step is idempotent, so it is safe to click any time.
#
# Switches:
#   -NoRestart     diagnose only, never touch processes
#   -ForceRestart  restart even the anchors that look healthy
#   -Force         accepted for compatibility; the pin is always written now
#   -NoPause       do not wait for Enter at the end (use this for remote runs)
#
# ASCII only on purpose.

param(
    [switch]$NoRestart,
    [switch]$ForceRestart,
    [switch]$Force,
    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'

$FWD  = 'RELAY_HOST_OR_IP'
$SSH  = "$env:WINDIR\System32\OpenSSH\ssh.exe"
$SELF = "$env:USERPROFILE\tunnel-repair.ps1"
$UP   = $env:USERPROFILE
$RUN  = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
# "tunnel self-repair" in Chinese, built from code points so this file stays ASCII
$DESKNAME = [string]([char]0x96A7 + [char]0x9053 + [char]0x81EA + [char]0x4FEE + [char]0x590D)
# guest-side portable sshd (what the tunnels actually forward to)
$SSHD_LNK = Join-Path $RUN ('sshserver-' + $env:USERNAME + '.lnk')
$SSHD_PS1 = "$env:USERPROFILE\sshserver\start-sshd.ps1"

$ANCHORS = @(
    @{ Tag = 'A'
       Label  = 'anchor A relay:18022'
       Port   = 18022
       Key    = 'PASTE_RELAY_HOST_KEY_A'
       Pin    = "$UP\.ssh\known_hosts.tunnel"
       Daemon = "$UP\start-ssh-tunnel.ps1"
       Log    = "$UP\ssh-tunnel.err"
       Lnk    = (Join-Path $RUN ('ssh-tunnel-' + $env:USERNAME + '.lnk')) },
    @{ Tag = 'B'
       Label  = 'anchor B relay:18222'
       Port   = 18222
       Key    = 'PASTE_RELAY_HOST_KEY_B'
       Pin    = "$UP\.ssh\known_hosts.anchorB"
       Daemon = "$UP\start-ssh-tunnel-b.ps1"
       Log    = "$UP\ssh-tunnel-anchorB.err"
       Lnk    = (Join-Path $RUN ('ssh-tunnel-b-' + $env:USERNAME + '.lnk')) }
)

function Say([string]$t, [string]$c) {
    if ($c) { Write-Host $t -ForegroundColor $c } else { Write-Host $t }
}
function Step([string]$t) { Write-Host ""; Write-Host $t -ForegroundColor Cyan }

function New-Shortcut([string]$path, [string]$script) {
    try {
        $ws = New-Object -ComObject WScript.Shell
        $sc = $ws.CreateShortcut($path)
        $sc.TargetPath       = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
        $sc.Arguments        = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
        $sc.WorkingDirectory = $UP
        $sc.WindowStyle      = 7
        $sc.Save()
        return $true
    } catch { return $false }
}

function Test-Tcp([string]$h, [int]$p, [int]$ms) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $t = $c.BeginConnect($h, $p, $null, $null)
        if ($t.AsyncWaitHandle.WaitOne($ms)) { $c.EndConnect($t); return $true }
        return $false
    } catch { return $false }
    finally { $c.Close() }
}

function Test-Sshd19022 {
    try { return (@(Get-NetTCPConnection -State Listen -LocalPort 19022 -ErrorAction Stop)).Count -gt 0 }
    catch { return ((netstat -an) -join "`n") -match ':19022\s+\S+\s+LISTENING' }
}

function Start-GuestSshd {
    # port-first check inside start-sshd.ps1 makes this idempotent; the link is the
    # same one the Startup folder uses, so behaviour matches a normal logon start.
    if (Test-Path -LiteralPath $SSHD_LNK) { Start-Process -FilePath $SSHD_LNK }
    elseif (Test-Path -LiteralPath $SSHD_PS1) {
        Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" `
            -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $SSHD_PS1) `
            -WindowStyle Hidden
    } else { return $false }
    for ($i = 1; $i -le 20; $i++) {
        Start-Sleep -Milliseconds 500
        if (Test-Sshd19022) { return $true }
    }
    return $false
}

function Get-AnchorState($a) {
    $leaf  = Split-Path -Leaf $a.Daemon
    $guard = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
               Where-Object { ("" + $_.CommandLine) -match [regex]::Escape($leaf) })
    $child = @(Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" -ErrorAction SilentlyContinue |
               Where-Object {
                   $c = "" + $_.CommandLine
                   ($c -match '-R 13401') -and ($c -match ('-p ' + $a.Port + '(\s|$)'))
               })
    $age = -1
    if ($child.Count -gt 0) { $age = [int]((Get-Date) - $child[0].CreationDate).TotalSeconds }
    $healthy = ($guard.Count -gt 0) -and ($child.Count -gt 0) -and ($age -ge 120)
    return @{ Guard = $guard; Child = $child; Age = $age; Healthy = $healthy }
}

# ---------------------------------------------------------------- 0. entries
Step "=== 0. entries ==="
$desk = [Environment]::GetFolderPath('Desktop')
$lnk  = Join-Path $desk ($DESKNAME + '.lnk')
if (Test-Path -LiteralPath $lnk) { Say "  desktop : $lnk" 'Green' }
elseif (New-Shortcut $lnk $SELF) { Say "  desktop : created $lnk" 'Green' }
else { Say "  desktop : could not create the shortcut" 'Red' }

foreach ($a in $ANCHORS) {
    if (Test-Path -LiteralPath $a.Lnk) { Say ("  startup " + $a.Tag + " : ok") 'Green' }
    elseif (New-Shortcut $a.Lnk $a.Daemon) { Say ("  startup " + $a.Tag + " : created") 'Green' }
    else { Say ("  startup " + $a.Tag + " : could not create") 'Red' }
}

# ---------------------------------------------------------------- 1. state
Step "=== 1. state ==="
$state = @{}
foreach ($a in $ANCHORS) {
    $s = Get-AnchorState $a
    $state[$a.Tag] = $s
    if ($s.Guard.Count -eq 0) { Say ("  " + $a.Tag + " guardian : not running") 'Yellow' }
    else { Say ("  " + $a.Tag + " guardian : pid " + $s.Guard[0].ProcessId) 'Green' }
    if ($s.Child.Count -eq 0) { Say ("  " + $a.Tag + " ssh      : not running") 'Yellow' }
    else { Say ("  " + $a.Tag + " ssh      : pid " + $s.Child[0].ProcessId + ", alive " + $s.Age + "s") 'Green' }
}

$listen19022 = Test-Sshd19022
if ($listen19022) { Say "  guest sshd 19022 : listening" 'Green' }
elseif ($NoRestart) { Say "  guest sshd 19022 : NOT listening (-NoRestart: not started)" 'Red' }
else { Say "  guest sshd 19022 : NOT listening - will start sshserver-<user>.lnk in step 4" 'Yellow' }

# ---------------------------------------------------------------- 2. pins
Step "=== 2. pins ==="
foreach ($a in $ANCHORS) {
    Say ("  --- anchor " + $a.Tag + " : " + $FWD + ":" + $a.Port + " ---") 'Gray'
    # no ssh-keyscan here on purpose: against some relays the Windows build
    # dies on KEX negotiation and takes the whole PowerShell session with it.
    # the pin below is the guard: if the router points somewhere else, the dial
    # fails with "Host key verification failed" instead of silently trusting it.
    if (Test-Tcp $FWD $a.Port 4000) { Say "    reachable" 'Gray' }
    else { Say "    NOT reachable right now (router rule, or that anchor host is down)" 'Yellow' }

    $need = $true
    if (Test-Path -LiteralPath $a.Pin) {
        $cur  = @(Get-Content -LiteralPath $a.Pin -ErrorAction SilentlyContinue)
        $want = "[${FWD}]:$($a.Port)"
        $hit  = @($cur | Where-Object { ("" + $_).StartsWith($want) -and ("" + $_) -match [regex]::Escape($a.Key) })
        if ($hit.Count -eq 1 -and $cur.Count -eq 1) { $need = $false }
    }
    if ($need) {
        $dir = Split-Path -Parent $a.Pin
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        if (Test-Path -LiteralPath $a.Pin) {
            $bak = $a.Pin + ".bak-" + (Get-Date -Format 'yyyyMMdd-HHmmss')
            Copy-Item -LiteralPath $a.Pin -Destination $bak -Force
            Say ("    backup: " + (Split-Path -Leaf $bak)) 'DarkGray'
        }
        $out = New-Object System.Collections.Generic.List[string]
        $out.Add("[${FWD}]:$($a.Port) ssh-ed25519 $($a.Key) anchor-" + $a.Tag)
        [IO.File]::WriteAllLines($a.Pin, $out, (New-Object Text.UTF8Encoding($false)))
        Say ("    rewritten: " + (Split-Path -Leaf $a.Pin)) 'Green'
    } else {
        Say "    already correct, untouched" 'Green'
    }
}

# ---------------------------------------------------------------- 3. daemon -> pin file
Step "=== 3. daemons point at their own pin file ==="
foreach ($a in $ANCHORS) {
    if (-not (Test-Path -LiteralPath $a.Daemon)) { Say ("  " + $a.Tag + " : daemon script missing") 'Red'; continue }
    $leaf = Split-Path -Leaf $a.Pin
    $want = 'UserKnownHostsFile="$env:USERPROFILE\.ssh\' + $leaf + '"'
    $bytes = [IO.File]::ReadAllBytes($a.Daemon)
    $bom   = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $raw   = [IO.File]::ReadAllText($a.Daemon)
    if ($raw.Contains($want)) { Say ("  " + $a.Tag + " : already correct") 'Green'; continue }
    $m = [regex]::Match($raw, 'UserKnownHostsFile="[^"]*"')
    if (-not $m.Success) { Say ("  " + $a.Tag + " : no UserKnownHostsFile line, left alone") 'Yellow'; continue }
    $bak = $a.Daemon + ".bak-" + (Get-Date -Format 'yyyyMMdd-HHmmss')
    Copy-Item -LiteralPath $a.Daemon -Destination $bak -Force
    $patched = $raw.Substring(0, $m.Index) + $want + $raw.Substring($m.Index + $m.Length)
    if ($bom) { [IO.File]::WriteAllText($a.Daemon, $patched, (New-Object Text.UTF8Encoding($true))) }
    else { [IO.File]::WriteAllText($a.Daemon, $patched, (New-Object Text.UTF8Encoding($false))) }
    Say ("  " + $a.Tag + " : patched to " + $leaf) 'Green'
}

# ---------------------------------------------------------------- 4. restart
if ($NoRestart) {
    Step "=== 4. restart ==="
    Say "  skipped (-NoRestart)" 'Yellow'
    if (-not $NoPause) { Write-Host ""; [void](Read-Host 'Press Enter to close') }
    exit 0
}

Step "=== 4. restart ==="
$listen19022 = Test-Sshd19022
if ($listen19022) { Say "  sshd 19022 : already listening" 'Green' }
else {
    Say "  sshd 19022 : not listening, starting sshserver-<user>.lnk" 'Yellow'
    if (Start-GuestSshd) { Say "  sshd 19022 : started" 'Green' }
    else { Say "  sshd 19022 : FAILED to start (see sshserver\sshd.log)" 'Red' }
}
foreach ($a in $ANCHORS) {
    $s = $state[$a.Tag]
    if ($s.Healthy -and -not $ForceRestart) { Say ("  " + $a.Tag + " : healthy, left alone") 'Green'; continue }
    if (-not (Test-Path -LiteralPath $a.Daemon)) { Say ("  " + $a.Tag + " : daemon script missing, skipped") 'Red'; continue }
    foreach ($p in $s.Guard) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    foreach ($p in $s.Child) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    Say ("  " + $a.Tag + " : killed guardian/child") 'Gray'
    Start-Sleep -Seconds 1
    if (Test-Path -LiteralPath $a.Lnk) { Start-Process -FilePath $a.Lnk }
    else {
        Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" `
            -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $a.Daemon) `
            -WindowStyle Hidden
    }
    Say ("  " + $a.Tag + " : relaunched") 'Green'
}

# ---------------------------------------------------------------- 5. verify
Step "=== 5. verify ==="
$final = @{}
foreach ($a in $ANCHORS) {
    $up  = $false
    $age = 0
    for ($i = 1; $i -le 12; $i++) {
        Start-Sleep -Seconds 5
        $c = @(Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" -ErrorAction SilentlyContinue |
               Where-Object {
                   $t = "" + $_.CommandLine
                   ($t -match '-R 13401') -and ($t -match ('-p ' + $a.Port + '(\s|$)'))
               })
        if ($c.Count -gt 0) {
            $age = [int]((Get-Date) - $c[0].CreationDate).TotalSeconds
            if ($age -ge 15) { $up = $true; break }
        }
    }
    $final[$a.Tag] = $up
    if ($up) { Say ("  " + $a.Tag + " : forward established, alive " + $age + "s") 'Green' }
    else { Say ("  " + $a.Tag + " : forward did NOT stay up") 'Red' }
}
$listen19022 = Test-Sshd19022

# ---------------------------------------------------------------- 6. summary
Step "=== 6. summary ==="
foreach ($a in $ANCHORS) {
    $mark = 'DOWN'
    $col  = 'Red'
    if ($final[$a.Tag]) { $mark = 'OK  '; $col = 'Green' }
    Say ("  anchor " + $a.Tag + "  " + $a.Label.PadRight(28) + " " + $mark) $col
}
$svcMark = 'DOWN'
$svcCol  = 'Red'
if ($listen19022) { $svcMark = 'OK  '; $svcCol = 'Green' }
Say ("  service     " + "guest sshd 19022".PadRight(28) + " " + $svcMark) $svcCol
foreach ($a in $ANCHORS) {
    Say ("  --- log " + $a.Tag + " (" + (Split-Path -Leaf $a.Log) + ") ---") 'Gray'
    if (Test-Path -LiteralPath $a.Log) { Get-Content -LiteralPath $a.Log -Tail 3 | ForEach-Object { Say ("    " + $_) 'Gray' } }
    else { Say "    (no log yet)" 'Gray' }
}

$anyUp = $false
foreach ($a in $ANCHORS) { if ($final[$a.Tag]) { $anyUp = $true } }

Say ""
if ($anyUp -and $listen19022) {
    Say "RESULT: anchors up and guest sshd 19022 listening - you can get in." 'Green'
    if (-not $NoPause) { Write-Host ""; [void](Read-Host 'Press Enter to close') }
    exit 0
}
if ($anyUp -and -not $listen19022) {
    Say "RESULT: DEGRADED - anchors are up but guest sshd 19022 is DOWN; you cannot get in." 'Red'
    Say "  start it: double-click sshserver-<user>.lnk (Startup folder), or run sshserver\start-sshd.ps1" 'Yellow'
    $sshdLog = Join-Path $env:USERPROFILE 'sshserver\sshd.log'
    if (Test-Path -LiteralPath $sshdLog) {
        Say "  --- sshd.log (tail 3) ---" 'Gray'
        Get-Content -LiteralPath $sshdLog -Tail 3 | ForEach-Object { Say ("    " + $_) 'Gray' }
    }
    if (-not $NoPause) { Write-Host ""; [void](Read-Host 'Press Enter to close') }
    exit 2
}
Say "RESULT: BOTH anchors are down." 'Red'
Say "  'Host key verification failed' -> re-run with -Force" 'Yellow'
Say "  'Connection timed out'          -> the router rule, or that anchor host is down" 'Yellow'
Say "  'Permission denied (publickey)' -> the guest key is not in that host's authorized_keys" 'Yellow'
if (-not $NoPause) { Write-Host ""; [void](Read-Host 'Press Enter to close') }
exit 1
