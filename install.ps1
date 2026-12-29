# Installs Network Atlas on Windows as a task that starts with the computer. Run it in a PowerShell window opened as administrator.
# Options go to Network Atlas: powershell -ExecutionPolicy Bypass -File install.ps1 -Options "--listen 0.0.0.0"
# Running it again updates the program and keeps the data. Data of version 1 is taken over. With Nmap from nmap.org it also identifies services.
# The setup program (windows/) runs this file too. It brings its own Python in the folder "python", and -KeepOptions: without new options those of the earlier installation stay.
param([string]$Options = "", [switch]$KeepOptions)
$ErrorActionPreference = "Stop"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Please open PowerShell as administrator." }
# Only one at a time installs or removes, because all use the same folders. Windows frees the lock when the program that holds it ends.
$lock = New-Object System.Threading.Mutex($false, "Global\Network Atlas setup")
$mine = try { $lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $true }  # the one before was ended in the middle
if (-not $mine) { $lock.Dispose(); throw "Network Atlas is being installed or removed at this moment. Try again when that has ended. Nothing was changed." }
trap { if ($mine) { $mine = $false; $lock.ReleaseMutex(); $lock.Dispose() }; break }
if ($KeepOptions -and -not $Options) {
    $earlier = Get-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue
    if ($earlier -and "$($earlier.Actions[0].Arguments)" -match '--data "[^"]*" ?(.*)$') { $Options = $Matches[1].Trim() }
}
if ($Options -notmatch '^[A-Za-z0-9.:/_ -]*$') { throw "These options cannot be used here: $Options" }

$bundled = Test-Path (Join-Path $PSScriptRoot "python\python.exe")
$runs_with = if ($bundled) { "python\python.exe" } else { "venv\Scripts\python.exe" }
if (-not $bundled) {
    # The version from the Microsoft Store runs only for the user who installed it, so it is left out.
    $python = Get-Command python.exe, py.exe -All -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*WindowsApps*" } |
        ForEach-Object { & $_.Source -c "import sys; print(sys.executable if sys.version_info >= (3, 10) else '')" } | Where-Object { $_ } | Select-Object -First 1
    if (-not $python) { throw "Python 3.10 or newer is needed. Install it from python.org for all users." }
}

$port = 8095
if ($Options -match '--port +(\d+)') {
    $wanted = $Matches[1].TrimStart("0")
    if ($wanted.Length -lt 1 -or $wanted.Length -gt 5 -or [int]$wanted -gt 65535) { throw "This port does not exist: $($Matches[1]). Choose one from 1 to 65535. Nothing was changed." }
    $port = [int]$wanted
}
# An earlier Network Atlas gives the port back. Any other program that holds it stops the installation here, before anything is copied, and the earlier one goes on.
$ran = (Get-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue).State -eq "Running"
Stop-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue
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
function Move-Folder($from, $to) {
    foreach ($wait in 1..10) {  # a program that is just ending, or a virus scanner, can hold a folder for a moment
        try { Move-Item $from $to -ErrorAction Stop; return } catch { if ($wait -eq 10) { throw } }
        Start-Sleep -Seconds 1
    }
}
$had_data = Test-Path $data
$touched = $placed = $false  # was the earlier version touched; is the folder the new one
try {
    if (Test-Path $new) { Remove-Item $new -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $new, $data | Out-Null
    Copy-Item (Join-Path $PSScriptRoot "atlas") $new -Recurse -Force
    if ($bundled) {
        "python", "uninstall.exe", "network-atlas.ico", "LICENSE" | ForEach-Object { Join-Path $PSScriptRoot $_ } | Where-Object { Test-Path $_ } | ForEach-Object { Copy-Item $_ $new -Recurse -Force }
        & (Join-Path $new $runs_with) -c "import atlas.api, atlas.engine"
        if ($LASTEXITCODE -ne 0) { throw "The program does not run on this computer." }
    } else {
        & $python -m venv (Join-Path $new "venv")
        if ($LASTEXITCODE -ne 0) { throw "Python could not create its environment in $new." }
        & (Join-Path $new "venv\Scripts\python.exe") -m pip install --quiet --disable-pip-version-check -r (Join-Path $PSScriptRoot "requirements.lock")
        if ($LASTEXITCODE -ne 0) { throw "The packages could not be installed. Is this computer connected to the internet?" }
        # Installed by the setup program before: its way to uninstall stays.
        "uninstall.exe", "network-atlas.ico" | ForEach-Object { Join-Path $place $_ } | Where-Object { Test-Path $_ } | ForEach-Object { Copy-Item $_ $new }
    }

    $words = "-B -m atlas serve --data `"$data\atlas.db`" $Options"
    $action = New-ScheduledTaskAction -Execute (Join-Path $place $runs_with) -Argument $words -WorkingDirectory $place
    $settings = New-ScheduledTaskSettingsSet -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $account = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\LOCAL SERVICE" -LogonType ServiceAccount
    icacls $data /grant "*S-1-5-19:(OI)(CI)M" | Out-Null
    if (Test-Path $old) { Remove-Item $old -Recurse -Force }
    $touched = $true
    if (Test-Path $place) { Move-Folder $place $old }
    $placed = $true  # before the move: if it fails, the earlier version must come back too
    Move-Folder $new $place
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
            if (Test-Path $old) { Move-Folder $old $place }
        }
        if ($before) { Register-ScheduledTask -TaskName "Network Atlas" -Xml $before -Force | Out-Null }
        else { Unregister-ScheduledTask -TaskName "Network Atlas" -Confirm:$false -ErrorAction SilentlyContinue }
    }
    Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue
    if (-not $had_data) { Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue }  # made by this installation; data from before always stays
    if ($ran) { Start-ScheduledTask -TaskName "Network Atlas" }
    throw $reason
}

# Devices introduce themselves with these messages. The firewall lets them in for Python only, and only in private networks. Without the rule Network Atlas works, but knows less.
# The rules of an earlier installation go first, also when this one does not listen (--no-passive).
try { Get-NetFirewallRule -Group "Network Atlas" -ErrorAction SilentlyContinue | Remove-NetFirewallRule } catch { Write-Warning "The earlier firewall rules could not be removed: $_" }
if ($Options -notmatch '--no-passive') {
    # The rule names the program of the process that shows the page, because it also holds the other connections.
    # That is not python.exe of the virtual environment: this one only starts the Python it was made from.
    $program = if ($bundled) { Join-Path $place $runs_with } else { try { (Get-Process -Id $heard.OwningProcess).Path } catch { $null } }
    if (-not $program) { Write-Warning "The firewall rule was not set, because Windows did not say which program to allow. Network Atlas works, but hears less. Run this again to repeat it." }
    else {
        $rule = @{ Group = "Network Atlas"; DisplayName = "Network Atlas: mDNS and UPnP"; Direction = "Inbound"; Action = "Allow"; Protocol = "UDP"; LocalPort = 5353, 1900; RemoteAddress = "LocalSubnet"; Profile = "Private", "Domain"; Program = $program }
        try { New-NetFirewallRule @rule | Out-Null } catch { Write-Warning "The firewall rule '$($rule.DisplayName)' could not be set, so Network Atlas will not hear these messages. Run this again to repeat it. The reason: $_" }
    }
    if (Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq "Public" }) {
        Write-Host "Windows treats a network of this computer as public. If it is your own, set it to private in the settings of Windows, or devices cannot introduce themselves."
    }
}
Set-Content (Join-Path $place "Network Atlas.url") "[InternetShortcut]", "URL=http://${at}:$port/"
Write-Host "Network Atlas runs: http://${at}:$port/"
if (Test-Path (Join-Path $place "uninstall.exe")) { Write-Host "To remove it: Windows settings, Installed apps, Network Atlas" }
else { Write-Host "To remove it: Unregister-ScheduledTask `"Network Atlas`" and Remove-NetFirewallRule -Group `"Network Atlas`", then delete $place, $old and $data" }
$mine = $false; $lock.ReleaseMutex(); $lock.Dispose()
