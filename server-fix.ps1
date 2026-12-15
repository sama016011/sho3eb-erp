# FIX_VERSION: 1
# Sho3eb ERP - instant server repair tool (run once on the server computer)
$ErrorActionPreference = 'Continue'
$Root = 'C:\Sho3ebServer'
$Base = '{{BASE}}'
$Code = '{{CODE}}'
$Task = 'Sho3eb Server'
function Ok($t) { Write-Host ('  [OK] ' + $t) -ForegroundColor Green }
function Warn($t) { Write-Host ('  [!]  ' + $t) -ForegroundColor Yellow }
function Bad($t) { Write-Host ('  [X]  ' + $t) -ForegroundColor Red }
function Step($n, $t) { Write-Host ''; Write-Host ('[' + $n + '/8] ' + $t) -ForegroundColor Cyan }
function ScriptOk($f, $kind) {
  if (-not (Test-Path $f)) { return $false }
  $tk = $null; $er = $null
  try { [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tk, [ref]$er) } catch { return $false }
  if ($er -and $er.Count -gt 0) { return $false }
  $t = [IO.File]::ReadAllText($f)
  if ($t -notmatch ($kind + '_VERSION:\s*\d+')) { return $false }
  $last = (($t.TrimEnd()) -split "`n")[-1].Trim()
  return ($last -match ('^#\s*' + $kind + '_END$'))
}
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host (' Sho3eb ERP - instant server repair (' + $Code + ')') -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan
if (-not $admin) { Bad 'Please run this file as Administrator (right click > Run as administrator).'; return }

Step 1 'Checking the installation'
if (-not (Test-Path "$Root\config.json")) { Bad 'C:\Sho3ebServer\config.json not found. Download and run the full setup program from the admin panel instead.'; return }
$cfg = Get-Content "$Root\config.json" -Raw | ConvertFrom-Json
if ($Base -like '*{{*') { $Base = ('' + $cfg.runnerUrl) -replace 'server-runner\.ps1.*$', ''; if (-not $Base) { $Base = 'https://sama016011.github.io/sho3eb-erp/' } }
if ($Code -like '*{{*') { $Code = '' }
Ok ('server code in config: ' + $cfg.code)
if ($Code -and $cfg.code -ne $Code) { Warn ('this tool was made for ' + $Code + ' but this computer is ' + $cfg.code) }
$changed = $false
foreach ($kv in @(@('runnerUrl', ($Base + 'server-runner.ps1')), @('sqlUrl', ($Base + 'server.sql')))) {
  if (-not $cfg.($kv[0])) { $cfg | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] -Force; $changed = $true }
}
if ($changed) { $cfg | ConvertTo-Json -Depth 6 | Set-Content "$Root\config.json" -Encoding UTF8; Ok 'config.json completed' }
New-Item -ItemType Directory -Force -Path "$Root\logs", "$Root\backups" | Out-Null

Step 2 'Antivirus exclusion and power settings'
try { Add-MpPreference -ExclusionPath $Root -ErrorAction Stop; Ok 'Windows Defender exclusion added for C:\Sho3ebServer' } catch { Warn 'could not add the antivirus exclusion (another antivirus?) - add C:\Sho3ebServer to its exclusions manually' }
try { powercfg /change standby-timeout-ac 0 | Out-Null; powercfg /change hibernate-timeout-ac 0 | Out-Null; Ok 'sleep disabled while on power (the server must stay awake)' } catch {}

Step 3 'Stopping the old runner'
try { Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue } catch {}
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { ('' + $_.CommandLine) -like '*\run.ps1*' } | ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force } catch {} }
Ok 'stopped'

Step 4 'Downloading and verifying the server runner'
$tmp = "$Root\run.dl.ps1"
try {
  Invoke-WebRequest -Uri ($cfg.runnerUrl + '?f=' + [DateTime]::Now.Ticks) -OutFile $tmp -UseBasicParsing -TimeoutSec 90
  Start-Sleep 2
  if (-not (Test-Path $tmp)) { Bad 'the file was removed right after download - this is the antivirus. Restore it from quarantine, add C:\Sho3ebServer to the exclusions and run this tool again.'; return }
  if (ScriptOk $tmp 'RUNNER') {
    if (Test-Path "$Root\run.ps1") { Copy-Item "$Root\run.ps1" "$Root\run.broken.ps1" -Force }
    Move-Item $tmp "$Root\run.ps1" -Force
    Ok ('runner installed: ' + (Get-Content "$Root\run.ps1" -TotalCount 1))
  } else { Bad 'the downloaded runner failed verification - not installed'; Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
} catch { Bad ('download failed: ' + $_ + ' - check the internet connection') }

Step 5 'Installing the guard (independent watchdog)'
try {
  $gtmp = "$Root\guard.dl.ps1"
  Invoke-WebRequest -Uri ($Base + 'server-guard.ps1?f=' + [DateTime]::Now.Ticks) -OutFile $gtmp -UseBasicParsing -TimeoutSec 90
  if (ScriptOk $gtmp 'GUARD') { Move-Item $gtmp "$Root\guard.ps1" -Force; Ok 'guard downloaded' } else { Bad 'guard file failed verification'; Remove-Item $gtmp -Force -ErrorAction SilentlyContinue }
} catch { Bad ('guard download failed: ' + $_) }
if (Test-Path "$Root\guard.ps1") {
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Root + '\guard.ps1"')
  $t1 = New-ScheduledTaskTrigger -AtStartup
  $t2 = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 3) -RepetitionDuration (New-TimeSpan -Days 3650)
  $pr = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $st = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
  Register-ScheduledTask -TaskName 'Sho3eb Guard' -Action $act -Trigger @($t1, $t2) -Principal $pr -Settings $st -Force | Out-Null
  Ok 'guard task registered (every 3 minutes + at startup)'
}

Step 6 'Checking the auto-start task'
$t = Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
if (-not $t) {
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Root + '\run.ps1"')
  $t1 = New-ScheduledTaskTrigger -AtStartup
  $t2 = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
  $pr = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName $Task -Action $act -Trigger @($t1, $t2) -Principal $pr -Settings $set -Force | Out-Null
  Ok 'auto-start task re-created'
} else { if ($t.State -eq 'Disabled') { Enable-ScheduledTask -TaskName $Task | Out-Null; Ok 'auto-start task was disabled - enabled' } else { Ok 'auto-start task present' } }

Step 7 'Starting the database and the runner'
try { Set-Service -Name 'sho3eb-pg' -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name 'sho3eb-pg' -ErrorAction Stop; Ok 'database service running' } catch { Bad ('database service: ' + $_) }
Start-ScheduledTask -TaskName $Task
try { Start-ScheduledTask -TaskName 'Sho3eb Guard' } catch {}
Ok 'runner started'

Step 8 'Waiting for the server to come online (up to 3 minutes)'
$okRun = $false
for ($i = 0; $i -lt 36; $i++) {
  Start-Sleep 5
  if (Test-Path "$Root\runner.alive") { if (((Get-Date) - (Get-Item "$Root\runner.alive").LastWriteTime).TotalSeconds -lt 90) { $okRun = $true } }
  $u = ''; if (Test-Path "$Root\current-url.txt") { $u = ('' + (Get-Content "$Root\current-url.txt" -Raw)).Trim() }
  if ($okRun -and $u) { break }
  Write-Host '.' -NoNewline
}
Write-Host ''
if ($okRun) { Ok 'the runner is working' } else { Bad 'the runner did not start - last log lines:' }
if (Test-Path "$Root\logs\runner.log") { Get-Content "$Root\logs\runner.log" -Tail 8 | ForEach-Object { Write-Host ('     ' + $_) } }
if ($u) { Ok ('public link: ' + $u) } else { Warn 'the internet link is still being created - check the admin panel in 2 minutes' }
Write-Host ''
Write-Host 'Done. The admin panel will show the server as connected within 1-2 minutes.' -ForegroundColor Green
Write-Host 'From now on the guard repairs the runner automatically and accepts commands from the admin panel.' -ForegroundColor Green
# FIX_END
