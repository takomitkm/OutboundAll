# tunnel-common.ps1 - 反向隧道守护共用库（二代重建，2026-10-25）
#
# 重建依据（都是实测件上的数据，不是凭记忆写的）：
#   调用点与函数名 <- start-tunnel.ps1.disabled（同批重写的 RDP 隧道孪生件，2358 B，本体存活）
#   日志行格式     <- ssh-tunnel.err 里二代时代写下的 164 行（147 WARN + 17 INFO）
#   退避阶梯       <- 同上，连续失败 k -> 重试秒数，且用相邻行的时间差独立复核过
#                      fail=0->20 1->20 2->40 3->80 4->160 >=5->300
# 两处只有区间、取不到原值的参数已在旁边标注，改之前先看注释里的实测范围。

$script:HealthyAfterSec = 120   # 单次存活超过它算"曾经健康"，失败计数归零。实测只能框出 (21s, 718s]
$script:MaxErrBytes     = 1MB   # 日志截断阈值。实测那份 559 KB 到被删都没触发过截断，所以这是新定的
$script:KeepErrLines    = 200   # 截断时保留的尾部行数
$script:TunnelLog       = $null

function Initialize-TunnelLog {
    param([Parameter(Mandatory)][string]$Path)
    $script:TunnelLog = $Path
    if (-not (Test-Path -LiteralPath $Path)) {
        # PS 5.1 的 >> 与 2>> 写出的就是 UTF-16LE，新建也按同一种编码，避免同一文件里两种编码混着
        Set-Content -LiteralPath $Path -Value '' -Encoding unicode
    }
}

function Write-TunnelLog {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Message = '',
        [string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -LiteralPath $Path -Value $line
}

function Write-TunnelErr {
    # 原生命令的 stderr 经 PowerShell 重定向后会变成一整段装饰过的错误记录
    # (所在位置/+ ~~~/CategoryInfo/FullyQualifiedErrorId)，实测二代只留首行正文。
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Text = ''
    )
    if (-not $Text) { return }
    $first = @($Text -split "\r?\n" | Where-Object { $_.Trim() -ne '' }) | Select-Object -First 1
    if ($first) { Write-TunnelLog -Path $Path -Level 'WARN' -Message ([string]$first).Trim() }
}

function Clear-TunnelErr {
    # 二代在这台机上从没截断过日志，所以这一支的原始语义考不出来，按"超过阈值才留尾"重定
    if (-not $script:TunnelLog) { return }
    if (-not (Test-Path -LiteralPath $script:TunnelLog)) { return }
    $fi = Get-Item -LiteralPath $script:TunnelLog
    if ($fi.Length -lt $script:MaxErrBytes) { return }
    $keep = @(Get-Content -LiteralPath $fi.FullName -Tail $script:KeepErrLines)
    Set-Content -LiteralPath $fi.FullName -Value $keep -Encoding unicode
}

function Get-NextDelay {
    param([int]$FailStreak)
    if ($FailStreak -le 1) { return 20 }
    if ($FailStreak -ge 5) { return 300 }
    return 20 * [int][Math]::Pow(2, $FailStreak - 1)
}
