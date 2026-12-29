# Runs install.ps1 and uninstall.ps1 in PowerShell on Linux with stand-ins for the parts of Windows. test_windows_setup.py calls it.
# BOX holds "Program Files", "ProgramData" and the unpacked setup program in src. What a stand-in is asked for goes into BOX/calls.
param([string]$Box, [string]$Script, [string]$Options = "", [switch]$KeepOptions, [switch]$Data)
$env:ProgramFiles = "$Box/pf"; $env:ProgramData = "$Box/pd"
$global:box = $Box
function global:say($what) { Add-Content "$box/calls" $what }
function global:icacls { say "icacls" }
function global:Get-ScheduledTask { param($TaskName) if (Test-Path "$box/task") { [pscustomobject]@{ State = (Get-Content "$box/state"); Actions = @([pscustomobject]@{ Arguments = (Get-Content "$box/task") }) } } }
function global:Export-ScheduledTask { param($TaskName) Get-Content "$box/task" }
function global:Stop-ScheduledTask { param($TaskName) if (Test-Path "$box/task") { "Ready" | Set-Content "$box/state" } }
function global:Start-ScheduledTask { param($TaskName) "Running" | Set-Content "$box/state"; say "start" }
function global:Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName) Remove-Item "$box/task", "$box/state"; say "unregister" }
function global:New-ScheduledTaskAction { param($Execute, $Argument, $WorkingDirectory) say "run $Execute"; if (Test-Path "$box/hold") { Set-Content "$box/holding" ""; while (Test-Path "$box/hold") { [System.Threading.Thread]::Sleep(100) } }; $Argument }
function global:New-ScheduledTaskSettingsSet { param($RestartCount, $RestartInterval, $ExecutionTimeLimit, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries) }
function global:New-ScheduledTaskPrincipal { param($UserId, $LogonType) say "as $UserId" }
function global:New-ScheduledTaskTrigger { param([switch]$AtStartup) }
function global:Register-ScheduledTask { param($TaskName, $Action, $Trigger, $Settings, $Principal, $Xml, [switch]$Force) "$Action$Xml" | Set-Content "$box/task"; "Ready" | Set-Content "$box/state" }
function global:running { (Test-Path "$box/state") -and (Get-Content "$box/state") -eq "Running" }
function global:Get-NetTCPConnection { param($State, $LocalPort) if (Test-Path "$box/foreign") { [pscustomobject]@{ OwningProcess = 4; LocalAddress = "0.0.0.0" } } elseif (running) { [pscustomobject]@{ OwningProcess = 7; LocalAddress = "127.0.0.1" } } }
function global:Invoke-RestMethod { param($Uri, $TimeoutSec) if ((Get-Content "$box/pf/Network Atlas/atlas/state") -notlike "good*") { throw "broken" }; [pscustomobject]@{ program = "Network Atlas" } }
function global:Get-Process { param($Id) if (Test-Path "$box/secret") { throw "access denied" }; if ($Id -ne 7) { throw "another process" }; [pscustomobject]@{ Path = "$box/base/python.exe" } }
# BOX/stuck: the prepared folder cannot be moved, as when a virus scanner holds it.
function global:Move-Item { [CmdletBinding()] param($Path, $Destination) if ((Test-Path "$box/stuck") -and $Path -like "*.new") { say "stuck"; throw "the folder is in use" }; Microsoft.PowerShell.Management\Move-Item $Path $Destination }
function global:Start-Sleep { param($Seconds) }
function global:Get-NetConnectionProfile { }
function global:Get-NetFirewallRule { param($Group) if (Test-Path "$box/rules") { "rules" } }
function global:Remove-NetFirewallRule { process { Remove-Item "$box/rules"; say "rules removed" } }
function global:New-NetFirewallRule { param($Group, $Direction, $Action, $Protocol, $Profile, $Program, $DisplayName, $LocalPort, $RemotePort, $RemoteAddress) if (Test-Path "$box/policy") { throw "blocked by policy" }; Add-Content "$box/rules" "$DisplayName|$LocalPort|$Profile|$Program" }
# The question for the rights of an administrator has no meaning here.
$text = (Get-Content "$Box/src/$Script" -Raw) -replace '(?m)^\$me = .*$', '' -replace '(?m)^if \(-not \$me\..*$', '' -replace 'Global\\Network Atlas setup', ('Global\atlas' + $Box.Replace('/', '-'))  # tests do not wait for each other
Set-Content "$Box/src/run.ps1" $text
$more = @{}
if ($Options) { $more.Options = $Options }
if ($KeepOptions) { $more.KeepOptions = $true }
if ($Data) { $more.Data = $true }
& "$Box/src/run.ps1" @more
