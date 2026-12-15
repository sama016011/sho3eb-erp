# GUARD_VERSION: 1
# ============================================================
# Sho3eb ERP - server guard (independent watchdog, runs every 3 minutes as SYSTEM)
# - repairs a damaged runner file (restores the previous copy or downloads a verified one)
# - starts the runner when it is not running and restarts it when it is stuck
# - keeps the database service running
# - reports to the main server and executes guard commands from the admin panel even when the runner is dead
# ============================================================
$ErrorActionPreference = 'Continue'
$Root = 'C:\Sho3ebServer'
$GuardVer = 1
$Task = 'Sho3eb Server'
function GLog($t) {
  $f = "$Root\logs\guard.log"
  try { if ((Test-Path $f) -and (Get-Item $f).Length -gt 1MB) { Move-Item $f "$f.1" -Force } } catch {}
  try { [IO.File]::AppendAllText($f, (Get-Date).ToString('s') + ' ' + $t + "`r`n") } catch {}
}
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
if (-not (Test-Path "$Root\config.json")) { exit 0 }
$cfg = Get-Content "$Root\config.json" -Raw | ConvertFrom-Json
$lock = New-Object System.Threading.Mutex($false, 'Global\Sho3ebServerGuard')
$got = $false; try { $got = $lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
if (-not $got) { exit 0 }

function ScriptOk($f, $needEnd) {
  if (-not (Test-Path $f)) { return $false }
  $tk = $null; $er = $null
  try { [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tk, [ref]$er) } catch { return $false }
  if ($er -and $er.Count -gt 0) { return $false }
  $t = [IO.File]::ReadAllText($f)
  if ($t -notmatch 'RUNNER_VERSION:\s*\d+') { return $false }
  $last = (($t.TrimEnd()) -split "`n")[-1].Trim()
  if ($needEnd -and $last -notmatch '^#\s*RUNNER_END$') { return $false }
  return $true
}
function RunnerVer($f) { if (Test-Path $f) { $h = Get-Content $f -TotalCount 1; if ($h -match 'RUNNER_VERSION:\s*(\d+)') { return [int]$Matches[1] } }; return 0 }
function Tail($f, $n) { if (Test-Path $f) { return ((Get-Content $f -Tail $n -ErrorAction SilentlyContinue) -join "`n") }; return '' }
function MainRpc($fn, $obj) {
  $body = $obj | ConvertTo-Json -Depth 8 -Compress
  Invoke-RestMethod -Method Post -TimeoutSec 25 -Uri ($cfg.main + '/rest/v1/rpc/' + $fn) -Headers @{ apikey = $cfg.mainKey; Authorization = ('Bearer ' + $cfg.mainKey) } -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body))
}
function FetchRunner {
  $u = $cfg.runnerUrl; if (-not $u) { return 'runnerUrl missing in config.json' }
  $tmp = "$Root\run.dl.ps1"
  Invoke-WebRequest -Uri ($u + '?g=' + [DateTime]::Now.Ticks) -OutFile $tmp -UseBasicParsing -TimeoutSec 60
  if (ScriptOk $tmp $true) {
    if (ScriptOk "$Root\run.ps1" $false) { Copy-Item "$Root\run.ps1" "$Root\run.prev.ps1" -Force -ErrorAction SilentlyContinue }
    Move-Item $tmp "$Root\run.ps1" -Force
    GLog ('runner v' + (RunnerVer "$Root\run.ps1") + ' installed from ' + $u)
    return ('runner v' + (RunnerVer "$Root\run.ps1") + ' installed')
  }
  Remove-Item $tmp -Force -ErrorAction SilentlyContinue
  return 'the downloaded runner is damaged - not installed'
}
function RunnerProcs { return @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { ('' + $_.CommandLine) -like '*\run.ps1*' }) }
function RestartRunner($why) {
  foreach ($p in (RunnerProcs)) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }
  Start-Sleep 2
  $t = Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
  if ($t -and $t.State -eq 'Disabled') { try { Enable-ScheduledTask -TaskName $Task | Out-Null } catch {} }
  if ($t) { try { Start-ScheduledTask -TaskName $Task } catch { GLog ('task start failed: ' + $_) } }
  else { Start-Process -FilePath 'powershell.exe' -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Root + '\run.ps1"') -WindowStyle Hidden }
  GLog ('runner restarted: ' + $why)
}

$st = [ordered]@{ guard = $GuardVer; at = (Get-Date).ToString('s'); host = $env:COMPUTERNAME; actions = @() }
try {
  # 1) runner file must be valid
  if (-not (ScriptOk "$Root\run.ps1" $false)) {
    $st.actions += 'runner file damaged'
    $fixed = $false
    try { $r = FetchRunner; $st.actions += $r; $fixed = ($r -like '*installed') } catch { $st.actions += ('download failed: ' + $_) }
    if (-not $fixed -and (ScriptOk "$Root\run.prev.ps1" $false)) { Copy-Item "$Root\run.prev.ps1" "$Root\run.ps1" -Force; $st.actions += 'previous runner restored' }
    RestartRunner 'runner file repaired'
  }
  # 2) database service
  try { $svc = Get-Service -Name 'sho3eb-pg' -ErrorAction Stop; if ($svc.StartType -eq 'Disabled') { Set-Service -Name 'sho3eb-pg' -StartupType Automatic }; if ($svc.Status -ne 'Running') { Start-Service -Name 'sho3eb-pg' -ErrorAction SilentlyContinue; $st.actions += 'database service started' } } catch { $st.db = 'service not found' }
  # 3) runner process alive and not stuck
  $alive = "$Root\runner.alive"; $age = -1
  if (Test-Path $alive) { $age = [int]((Get-Date) - (Get-Item $alive).LastWriteTime).TotalSeconds }
  $procs = RunnerProcs
  $st.runner_age = $age; $st.runner_procs = $procs.Count; $st.runner_ver = (RunnerVer "$Root\run.ps1")
  if ($procs.Count -eq 0) { RestartRunner 'not running'; $st.actions += 'runner started' }
  elseif ($age -gt 1200) { RestartRunner ('stuck for ' + $age + 's'); $st.actions += 'runner restarted (stuck)' }
  $ti = $null; try { $ti = Get-ScheduledTask -TaskName $Task -ErrorAction Stop | Get-ScheduledTaskInfo } catch {}
  if ($ti) { $st.task_last = ('' + $ti.LastRunTime); $st.task_result = $ti.LastTaskResult } else { $st.task_last = 'task missing' }
  $st.last_runner_log = (Tail "$Root\logs\runner.log" 3)
} catch { $st.error = ('' + $_); GLog ('error: ' + $_) }
if ($st.actions.Count) { GLog ('actions: ' + ($st.actions -join '; ')) }

# 4) report to the main server + guard commands from the admin panel
try {
  $cmds = MainRpc 'erp_server_guard' @{ _code = $cfg.code; _secret = $cfg.secret; _state = $st }
  foreach ($c in @($cmds)) {
    if (-not $c -or -not $c.cmd) { continue }
    $ok = $true; $res = ''
    try {
      switch ($c.cmd) {
        'g_reinstall' { $res = FetchRunner; RestartRunner 'reinstall requested from the admin panel' }
        'g_restart_runner' { RestartRunner 'requested from the admin panel'; $res = 'runner restarted' }
        'g_restart_all' {
          Get-Process postgrest, cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
          Restart-Service -Name 'sho3eb-pg' -Force -ErrorAction SilentlyContinue
          RestartRunner 'full restart requested from the admin panel'
          $res = 'database, API, internet link and runner restarted'
        }
        'g_logs' {
          $task = ''; try { $task = (Get-ScheduledTask -TaskName $Task | Get-ScheduledTaskInfo | Select-Object LastRunTime, LastTaskResult, NextRunTime | Out-String).Trim() } catch { $task = 'task missing' }
          $res = @{ guard = (Tail "$Root\logs\guard.log" 40); run = (Tail "$Root\logs\runner.log" 60); tunnel = (Tail "$Root\logs\tunnel.log" 20); api = (Tail "$Root\logs\api.err.log" 15); task = $task; state = ($st | ConvertTo-Json -Compress) }
        }
        'g_reboot' { $res = 'rebooting in 20 seconds' }
        default { $ok = $false; $res = 'unknown guard command' }
      }
    } catch { $ok = $false; $res = ('' + $_) }
    try { MainRpc 'erp_server_cmd_done' @{ _code = $cfg.code; _secret = $cfg.secret; _id = $c.id; _ok = $ok; _result = @{ v = $res } } | Out-Null } catch { GLog ('report error: ' + $_) }
    GLog ('command ' + $c.cmd + ' ok=' + $ok)
    if ($c.cmd -eq 'g_reboot' -and $ok) { Start-Sleep 3; shutdown.exe /r /t 20 /c "Sho3eb server restart requested from the admin panel" }
  }
} catch { if (('' + $_) -notmatch 'erp_server_guard|PGRST202|404') { GLog ('main server: ' + $_) } }
try { $lock.ReleaseMutex() } catch {}
# GUARD_END
