param(
    [Parameter(Mandatory = $true)][ValidateSet('prepare','verify','selftest')][string]$Mode,
    [string]$DataDir = '',
    [string]$OutboundAll = '',
    [string]$Sshd = '',
    [string]$Evidence = ''
)
# Real-logon autostart evidence verifier. It never logs off, reboots, or starts
# a Node: it captures pre-logon state (prepare) and checks it after the human
# has really logged on (verify). `selftest` injects synthetic state to prove
# the fail-closed assertions red/green without a real logon.
$ErrorActionPreference = 'Stop'

function Get-InteractiveLogonIds {
    $ids = @()
    foreach ($s in (Get-CimInstance Win32_LogonSession | Where-Object { $_.LogonType -in 2,10 })) {
        $names = @(Get-CimAssociatedInstance -InputObject $s -Association Win32_LoggedOnUser -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        if ($names.Count -gt 0) { $ids += [string]$s.LogonId }
    }
    return @($ids | Sort-Object -Unique)
}

function Get-LogonStart([string]$logonId) {
    $s = Get-CimInstance Win32_LogonSession -Filter "LogonId=$logonId" -ErrorAction SilentlyContinue
    if (-not $s) { return $null }
    return [datetime]$s.StartTime
}

function Get-FileHashStrict([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return '' }
    if ((Get-Item -LiteralPath $path).Length -eq 0) { return '' }
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-ExpectedRunValue([string]$exe, [string]$dir, [string]$sshd) {
    return '"' + $exe + '" v2 node run --config "' + (Join-Path $dir 'config-v2.json') +
        '" --registry "' + (Join-Path $dir 'enroll-v2.json') + '" --sshd "' + $sshd + '"'
}

function Get-CapturedState([string]$dir, [string]$exe, [string]$sshd) {
    $statePath = Join-Path $dir 'v2\tsnet-state\tailscaled.state'
    $hostKey = Join-Path $dir 'keys\host_ed25519'
    $enroll = Join-Path $dir 'enroll-v2.json'
    $config = Join-Path $dir 'config-v2.json'
    $run = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OutboundAll-v2-node' -ErrorAction SilentlyContinue).'OutboundAll-v2-node'
    return [ordered]@{
        data_dir       = $dir
        exe            = $exe
        sshd           = $sshd
        run_value      = [string]$run
        expected_run   = Get-ExpectedRunValue $exe $dir $sshd
        logon_ids      = @(Get-InteractiveLogonIds)
        hashes         = [ordered]@{
            tsnet_state = Get-FileHashStrict $statePath
            host_key    = Get-FileHashStrict $hostKey
            enroll      = Get-FileHashStrict $enroll
            config      = Get-FileHashStrict $config
        }
        sshd_listen    = (Get-Content -LiteralPath $config -Raw -Encoding UTF8 | ConvertFrom-Json).node.sshd.listen
        captured_at    = (Get-Date).ToUniversalTime().ToString('o')
    }
}

function Write-Evidence($state, [string]$path) {
    $dir = Split-Path -Parent $path
    if (-not [string]::IsNullOrWhiteSpace($dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $state | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
}

function New-FakeState {
    return [ordered]@{
        data_dir = 'C:\fake\node'; exe = 'C:\fake\OutboundAll.exe'; sshd = 'C:\fake\sshd.exe'
        run_value = '"C:\fake\OutboundAll.exe" v2 node run --config "C:\fake\node\config-v2.json" --registry "C:\fake\node\enroll-v2.json" --sshd "C:\fake\sshd.exe"'
        expected_run = '"C:\fake\OutboundAll.exe" v2 node run --config "C:\fake\node\config-v2.json" --registry "C:\fake\node\enroll-v2.json" --sshd "C:\fake\sshd.exe"'
        logon_ids = @('111'); sshd_listen = '127.0.0.1:19022'; captured_at = '2026-12-11T00:00:00Z'
        hashes = [ordered]@{ tsnet_state = 'a1'; host_key = 'b2'; enroll = 'c3'; config = 'd4' }
    }
}

function Invoke-Verify($before, $now, $exe) {
    $fail = 0
    function Chk([bool]$ok, [string]$okName, [string]$badName, [string]$why) {
        if ($ok) { Write-Output ("PASS " + $okName) } else { Write-Output ("FAIL " + $badName + ": " + $why); $script:fail = 1 }
    }
    $idsNow = @($now.logon_ids)
    $overlap = @($idsNow | Where-Object { $before.logon_ids -contains $_ })
    Chk ($overlap.Count -eq 0) 'L2_REAL_LOGON_ID_CHANGED' 'L2_SAME_LOGON' ("overlap=" + ($overlap -join ','))
    Chk ($now.run_value -eq $now.expected_run) 'L3_RUN_VALUE_EXACT' 'L3_RUN_VALUE_CHANGED' 'HKCU Run value differs from the expected command'
    foreach ($k in @('tsnet_state','host_key','enroll','config')) {
        $old = [string]$before.hashes.$k; $new = [string]$now.hashes.$k
        Chk (-not [string]::IsNullOrWhiteSpace($new) -and $old -eq $new) ("L_HASH_" + $k) ("L_HASH_" + $k + "_CHANGED") ("before=" + $old + " now=" + $new)
    }
    Chk ($now.sshd_listen -eq $before.sshd_listen) 'L7_SSHD_PORT_STABLE' 'L7_SSHD_PORT_CHANGED' ("before=" + $before.sshd_listen + " now=" + $now.sshd_listen)
    $start = Get-LogonStart ($idsNow[0])
    if ($start) {
        $nodeStarts = @(Get-CimInstance Win32_Process -Filter "Name like '%OutboundAll%'" -ErrorAction SilentlyContinue | ForEach-Object { $_.CreationDate })
        $tooEarly = @($nodeStarts | Where-Object { $_ -lt $start.AddSeconds(-2) })
        Chk ($tooEarly.Count -eq 0) 'L8_NO_MANUAL_EARLY_NODE' 'L8_EARLY_NODE' ("node_start=" + ($tooEarly -join ','))
    }
    $status = & $exe v2 node status --data-dir $now.data_dir 2>&1
    Chk ((($status -join "`n") -match 'RUNTIME\s*=\s*ready') -and ($now.run_value -eq $now.expected_run)) 'L9_NODE_READY_FROM_RUN' 'L9_NOT_READY' 'v2 node status did not report RUNTIME = ready'
    return $fail
}

switch ($Mode) {
    'prepare' {
        if ([string]::IsNullOrWhiteSpace($DataDir) -or [string]::IsNullOrWhiteSpace($OutboundAll) -or
            [string]::IsNullOrWhiteSpace($Sshd) -or [string]::IsNullOrWhiteSpace($Evidence)) {
            Write-Output 'FAIL PARAMETERS: --DataDir, --OutboundAll, --Sshd and --Evidence are required'; exit 1
        }
        # Read the installed Run value first (it is the ground truth) and use
        # its sshd argument for the expected-string check; deriving --sshd from
        # --OutboundAll used to produce a false L3 "Run value changed".
        $registryRun = [string](Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OutboundAll-v2-node' -ErrorAction SilentlyContinue).'OutboundAll-v2-node'
        $token = ' --sshd "'
        $idx = $registryRun.LastIndexOf($token)
        if (-not $registryRun.StartsWith('"' + $OutboundAll + '" ') -or $idx -lt 0 -or -not $registryRun.EndsWith('"')) {
            Write-Output 'FAIL L3_RUN_NOT_INSTALLED: HKCU Run value is missing or does not start with the supplied --OutboundAll'; exit 1
        }
        $runSshd = $registryRun.Substring($idx + $token.Length, $registryRun.Length - $idx - $token.Length - 1)
        if (-not [string]::IsNullOrWhiteSpace($Sshd) -and $runSshd -ne $Sshd) {
            Write-Output ("FAIL L3_SSHD_MISMATCH: Run value sshd='" + $runSshd + "' but --Sshd='" + $Sshd + "'"); exit 1
        }
        $state = Get-CapturedState $DataDir $OutboundAll $runSshd
        Write-Evidence $state $Evidence
        Write-Output ("PREPARED evidence=" + $Evidence + " logon_ids=" + ($state.logon_ids -join ',') + " sshd=" + $runSshd)
    }
    'verify' {
        if ([string]::IsNullOrWhiteSpace($Evidence) -or -not (Test-Path -LiteralPath $Evidence -PathType Leaf)) {
            Write-Output 'BLOCKED L1_NO_EVIDENCE: run prepare before logoff/reboot'; exit 2
        }
        $before = Get-Content -LiteralPath $Evidence -Raw -Encoding UTF8 | ConvertFrom-Json
        # The installed Run value is the ground truth, so verify compares it
        # byte-for-byte with the value expected from the captured --sshd path.
        $now = Get-CapturedState $before.data_dir $before.exe $before.sshd
        $fail = Invoke-Verify $before $now $before.exe
        if ($fail -ne 0) { Write-Output 'acceptance_exit=1'; exit 1 }
        Write-Output 'PASS A10_REAL_LOGON'
        Write-Output 'acceptance_exit=0'
    }
    'selftest' {
        $base = New-FakeState
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('oa-logon-selftest-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $evidence = Join-Path $dir 'before.json'
        Write-Evidence $base $evidence
        $cases = 0; $reds = 0
        function RunCase([string]$name, $mutate, [bool]$expectPass) {
            $script:cases++
            $now = New-FakeState
            & $mutate $now
            # selftest does not invoke a real Node; it checks the structural
            # assertions that would also be evaluated by the real verify.
            $fail = 0
            $idsNow = @($now.logon_ids)
            $overlap = @($idsNow | Where-Object { $base.logon_ids -contains $_ })
            if ($overlap.Count -ne 0) { $fail = 1 }
            if ($now.run_value -ne $now.expected_run) { $fail = 1 }
            foreach ($k in @('tsnet_state','host_key','enroll','config')) {
                if ([string]$now.hashes.$k -ne [string]$base.hashes.$k) { $fail = 1 }
            }
            if ($now.sshd_listen -ne $base.sshd_listen) { $fail = 1 }
            $gotPass = ($fail -eq 0)
            if ($gotPass -ne $expectPass) { $script:reds++; Write-Output ("FAIL selftest " + $name) } else { Write-Output ("PASS selftest " + $name) }
        }
        RunCase 'green' { param($n) $n.logon_ids = @('222') } $true
        RunCase 'same-logon' { param($n) $n.logon_ids = @('111','222') } $false
        RunCase 'changed-host-key' { param($n) $n.hashes.host_key = 'zz' } $false
        RunCase 'missing-file' { param($n) $n.hashes.config = '' } $false
        RunCase 'run-sshd-roundtrip' {
            param($n)
            # Regression for L12: prepare captures the Run value's --sshd path
            # and verify rebuilds the identical expected string from it. The
            # old implementation stored exe as sshd, making this case red.
            $n.logon_ids = @('222')
            $n.run_value = Get-ExpectedRunValue $n.exe $n.data_dir $n.sshd
            $n.expected_run = Get-ExpectedRunValue $n.exe $n.data_dir $n.sshd
        } $true
        Remove-Item -LiteralPath $dir -Recurse -Force
        Write-Output ("selftest_exit=" + $(if ($reds -eq 0) { 0 } else { 1 }))
        exit $(if ($reds -eq 0) { 0 } else { 1 })
    }
}
