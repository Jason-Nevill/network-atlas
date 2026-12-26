# Installs Network Atlas on Windows as a task that starts with the computer. Run it in a PowerShell window opened as administrator.
# Options go to Network Atlas: powershell -ExecutionPolicy Bypass -File install.ps1 -Options "--listen 0.0.0.0"
# Running it again updates the program and keeps the data. Data of version 1 is taken over. With Nmap from nmap.org it also identifies services.
param([string]$Options = "")
$ErrorActionPreference = "Stop"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Please open PowerShell as administrator." }
if ($Options -notmatch '^[A-Za-z0-9.:/_ -]*$') { throw "These options cannot be used here: $Options" }

# The version from the Microsoft Store runs only for the user who installed it, so it is left out.
$python = Get-Command python.exe, py.exe -All -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*WindowsApps*" } |
    ForEach-Object { & $_.Source -c "import sys; print(sys.executable if sys.version_info >= (3, 10) else '')" } | Where-Object { $_ } | Select-Object -First 1
if (-not $python) { throw "Python 3.10 or newer is needed. Install it from python.org for all users." }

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
# Everything new is prepared beside the earlier version. If anything fails until the new one shows its page, the earlier one comes back.
$new = "$place.new"
$old = "$place.old"
$before = if (Get-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue) { Export-ScheduledTask -TaskName "Network Atlas" }
$touched = $placed = $false  # was the earlier version touched; is the folder the new one
try {
    if (Test-Path $new) { Remove-Item $new -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $new, $data | Out-Null
    Copy-Item (Join-Path $PSScriptRoot "atlas") $new -Recurse -Force
    & $python -m venv (Join-Path $new "venv")
    if ($LASTEXITCODE -ne 0) { throw "Python could not create its environment in $new." }
    & (Join-Path $new "venv\Scripts\python.exe") -m pip install --quiet --disable-pip-version-check -r (Join-Path $PSScriptRoot "requirements.lock")
    if ($LASTEXITCODE -ne 0) { throw "The packages could not be installed. Is this computer connected to the internet?" }

    $words = "-B -m atlas serve --data `"$data\atlas.db`" $Options"
    $action = New-ScheduledTaskAction -Execute (Join-Path $place "venv\Scripts\python.exe") -Argument $words -WorkingDirectory $place
    $settings = New-ScheduledTaskSettingsSet -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $account = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\LOCAL SERVICE" -LogonType ServiceAccount
    icacls $data /grant "*S-1-5-19:(OI)(CI)M" | Out-Null
    if (Test-Path $old) { Remove-Item $old -Recurse -Force }
    $touched = $true
    if (Test-Path $place) { Move-Item $place $old }
    $placed = $true
    Move-Item $new $place
    Register-ScheduledTask -TaskName "Network Atlas" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -Principal $account -Force | Out-Null
    Start-ScheduledTask -TaskName "Network Atlas"
    $runs = $false
    foreach ($wait in 1..60) {
        # Not only something at this port, but this program.
        $heard = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($heard) {
            $at = if ($heard.LocalAddress -in "0.0.0.0", "::") { "127.0.0.1" } elseif ($heard.LocalAddress -like "*:*") { "[$($heard.LocalAddress)]" } else { $heard.LocalAddress }
            try { $runs = (Invoke-RestMethod "http://${at}:$port/health" -TimeoutSec 5).program -eq "Network Atlas" } catch { $runs = $false }
        }
        if ($runs) { break }
        Start-Sleep -Seconds 1
    }
    if (-not $runs) { throw "The new version did not start within a minute." }
} catch {
    $reason = $_
    if ($touched) {
        Stop-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        if ($placed) {
            Remove-Item $place -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $old) { Move-Item $old $place }
        }
        if ($before) { Register-ScheduledTask -TaskName "Network Atlas" -Xml $before -Force | Out-Null }
        else { Unregister-ScheduledTask -TaskName "Network Atlas" -Confirm:$false -ErrorAction SilentlyContinue }
    }
    Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue
    if ($ran) { Start-ScheduledTask -TaskName "Network Atlas" }
    throw $reason
}
Write-Host "Network Atlas runs: http://127.0.0.1:$port/"
Write-Host "To remove it: Unregister-ScheduledTask `"Network Atlas`", then delete $place, $old and $data"
