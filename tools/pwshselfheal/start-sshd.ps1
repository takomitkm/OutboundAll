$ErrorActionPreference = 'Continue'
$b = Join-Path $env:USERPROFILE 'sshserver\OpenSSH-Win64'
$c = Join-Path $env:USERPROFILE 'sshserver\sshd_config'
$lg = Join-Path $env:USERPROFILE 'sshserver\sshd.log'
$l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 19022)
try { $l.Start(); $l.Stop() } catch { exit 0 }
Start-Process -FilePath (Join-Path $b 'sshd.exe') -ArgumentList '-f', $c, '-E', $lg -WindowStyle Hidden
