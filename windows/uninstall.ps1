# Removes Network Atlas from Windows: the task, the firewall rules and the program. The data (devices, names, history) stays, unless -Data is given.
param([switch]$Data)
$ErrorActionPreference = "Stop"
$place = Join-Path $env:ProgramFiles "Network Atlas"
Stop-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue
if (Get-ScheduledTask -TaskName "Network Atlas" -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName "Network Atlas" -Confirm:$false }
Get-NetFirewallRule -Group "Network Atlas" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$folders = @($place, "$place.old", "$place.new")
if ($Data) { $folders += Join-Path $env:ProgramData "Network Atlas" }
foreach ($folder in $folders) {
    foreach ($wait in 1..15) {  # the program may still be ending
        if (-not (Test-Path $folder)) { break }
        try { Remove-Item $folder -Recurse -Force } catch { if ($wait -eq 15) { throw } }
        Start-Sleep -Seconds 1
    }
}
Write-Host "Network Atlas is removed."
