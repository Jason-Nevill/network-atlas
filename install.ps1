# Installs Network Atlas on Windows as a task that starts with the computer. Run it in a PowerShell window opened as administrator.
# Options go to Network Atlas: powershell -ExecutionPolicy Bypass -File install.ps1 -Options "--listen 0.0.0.0"
param([string]$Options = "")
$ErrorActionPreference = "Stop"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Please open PowerShell as administrator." }
if ($Options -notmatch '^[A-Za-z0-9.:/_ -]*$') { throw "These options cannot be used here: $Options" }

# The version from the Microsoft Store runs only for the user who installed it, so it is left out.
$python = Get-Command python.exe, py.exe -All -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*WindowsApps*" } |
    ForEach-Object { & $_.Source -c "import sys; print(sys.executable if sys.version_info >= (3, 9) else '')" } | Where-Object { $_ } | Select-Object -First 1
if (-not $python) { throw "Python 3.9 or newer is needed. Install it from python.org for all users." }

# An earlier Network Atlas gives the port back. Any other program that holds it stops the installation here, before anything is copied, and the earlier one goes on.
$ran = (Get-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue).State -eq "Running"
Stop-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue
$port = if ($Options -match '--port +(\d+)') { [int]$Matches[1] } else { 8095 }
foreach ($wait in 1..10) {
    $taken = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $taken) { break }
    Start-Sleep -Seconds 1
}
if ($taken) {
    if ($ran) { Start-ScheduledTask -TaskName "Network Atlas" }
    throw "Port $port is used by another program (process $($taken.OwningProcess)). Stop it, or choose another port with -Options `"--port 8096`"."
}

$place = Join-Path $env:ProgramFiles "Network Atlas"
$data = Join-Path $env:ProgramData "Network Atlas"
New-Item -ItemType Directory -Force -Path (Join-Path $place "web"), $data | Out-Null
Copy-Item (Join-Path $PSScriptRoot "network_atlas.py") $place -Force
Copy-Item (Join-Path $PSScriptRoot "web\*") (Join-Path $place "web") -Force

$words = "-B `"$place\network_atlas.py`" serve --data `"$data\network-atlas.db`" $Options"
$action = New-ScheduledTaskAction -Execute $python -Argument $words -WorkingDirectory $place
$settings = New-ScheduledTaskSettingsSet -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$account = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\LOCAL SERVICE" -LogonType ServiceAccount
icacls $data /grant "*S-1-5-19:(OI)(CI)M" | Out-Null
Register-ScheduledTask -TaskName "Network Atlas" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -Principal $account -Force | Out-Null
Start-ScheduledTask -TaskName "Network Atlas"
Write-Host "Network Atlas runs: http://127.0.0.1:$port/"
Write-Host "To remove it: Unregister-ScheduledTask `"Network Atlas`", then delete $place and $data"
