# RUNNER_VERSION: 2
# ============================================================
# Sho3eb ERP - server runner (keeps the local server healthy)
# - PostgreSQL service, PostgREST API and the Cloudflare tunnel are checked every 30 seconds
# - The public link is tested from outside; a dead tunnel ("Tunnel not found") is replaced automatically
# - Heartbeat every minute with health + specs; remote maintenance commands from the admin panel
# - Daily backup (14 days kept), log rotation, self-update
# ============================================================
$ErrorActionPreference = 'Continue'
$Root = 'C:\Sho3ebServer'
$RunnerVer = 2
$cfg = Get-Content "$Root\config.json" -Raw | ConvertFrom-Json
$env:PATH = "$Root\pgsql\bin;$env:PATH"
$env:PGPASSWORD = $cfg.pgPass
$env:PGOPTIONS = '-c client_min_messages=warning'
$tlog = "$Root\logs\tunnel.log"
$api = 'http://127.0.0.1:' + $cfg.apiPort
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
$S = @{ lastBackup = ''; tunFail = 0; apiFail = 0; pgFail = 0; heals = 0; lastHeal = ''; lastErr = ''; tunStart = [DateTime]::MinValue; lastTunRestart = [DateTime]::MinValue; tunRestarts = 0; url = ''; tunOk = $false; apiOk = $false; pgOk = $false; lastBeat = [DateTime]::MinValue; lastUpdChk = [DateTime]::MinValue; started = (Get-Date) }

function Log($t) {
  $f = "$Root\logs\run.log"
  try { if ((Test-Path $f) -and (Get-Item $f).Length -gt 2MB) { Move-Item $f "$f.1" -Force } } catch {}
  Add-Content -Path $f -Value ((Get-Date).ToString('s') + ' ' + $t)
}
function MainRpc($fn, $obj) {
  $body = $obj | ConvertTo-Json -Depth 8 -Compress
  Invoke-RestMethod -Method Post -TimeoutSec 25 -Uri ($cfg.main + '/rest/v1/rpc/' + $fn) -Headers @{ apikey = $cfg.mainKey; Authorization = ('Bearer ' + $cfg.mainKey) } -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body))
}
function ApiOk($base) {
  try { $r = Invoke-RestMethod -Method Post -TimeoutSec 15 -Uri ($base + '/rpc/erp_srv_info') -ContentType 'application/json' -Body (@{ _secret = $cfg.secret } | ConvertTo-Json -Compress); return ($r.code -eq $cfg.code) } catch { return $false }
}
function NetOk {
  try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 12 -Uri ($cfg.main + '/rest/v1/') -Headers @{ apikey = $cfg.mainKey } | Out-Null; return $true } catch { if ($_.Exception.Response) { return $true }; return $false }
}
function PgOk { & "$Root\pgsql\bin\pg_isready.exe" -h 127.0.0.1 -p $cfg.pgPort 2>&1 | Out-Null; return ($LASTEXITCODE -eq 0) }
function StartDb { Log 'db: restarting service'; Restart-Service -Name 'sho3eb-pg' -Force -ErrorAction SilentlyContinue; Start-Sleep 6 }
function StartApi {
  Get-Process postgrest -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep 1
  Start-Process -FilePath "$Root\bin\postgrest.exe" -ArgumentList ('"' + $Root + '\postgrest.conf"') -NoNewWindow -RedirectStandardOutput "$Root\logs\api.out.log" -RedirectStandardError "$Root\logs\api.err.log"
  Log 'api: (re)started'; Start-Sleep 4
}
function TunUrl {
  if (Test-Path $tlog) { $m = Select-String -Path $tlog -Pattern 'https://[a-z0-9-]+\.trycloudflare\.com' | Select-Object -Last 1; if ($m) { return $m.Matches[0].Value } }
  return ''
}
function TunDead {
  if (-not (Test-Path $tlog)) { return $false }
  $t = (Get-Content $tlog -Tail 12 -ErrorAction SilentlyContinue) -join "`n"
  return ($t -match 'Tunnel not found|Unauthorized|failed to request quick Tunnel|Too Many Requests|error="context canceled"')
}
function StartTunnel($why) {
  Get-Process cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep 2
  if (Test-Path $tlog) { Move-Item $tlog "$tlog.old" -Force -ErrorAction SilentlyContinue }
  Start-Process -FilePath "$Root\bin\cloudflared.exe" -ArgumentList @('tunnel', '--no-autoupdate', '--protocol', 'http2', '--url', $api, '--logfile', ('"' + $tlog + '"')) -WindowStyle Hidden
  $S.tunStart = Get-Date; $S.lastTunRestart = Get-Date; $S.tunRestarts++; $S.url = ''; $S.tunFail = 0
  Log ('tunnel: (re)started - ' + $why)
  for ($i = 0; $i -lt 25; $i++) { Start-Sleep 3; $u = TunUrl; if ($u) { $S.url = $u; break } }
  if ($S.url) { Start-Sleep 6; $S.tunOk = ApiOk $S.url; Log ('tunnel: new link ' + $S.url + ' ok=' + $S.tunOk) }
}
function Heal($what) { $S.heals++; $S.lastHeal = (Get-Date).ToString('s') + ' ' + $what }
function Backup {
  $d = (Get-Date).ToString('yyyy-MM-dd_HHmm')
  $f = "$Root\backups\sho3eb-$d.dump"
  & "$Root\pgsql\bin\pg_dump.exe" -h 127.0.0.1 -p $cfg.pgPort -U postgres -Fc -f $f sho3eb 2>$null
  Get-ChildItem "$Root\backups\*.dump" | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-14) } | Remove-Item -ErrorAction SilentlyContinue
  Log ('backup ' + $f)
  if (Test-Path $f) { return @{ file = (Split-Path $f -Leaf); mb = [math]::Round((Get-Item $f).Length / 1MB, 2) } } else { return @{ error = 'backup failed' } }
}
function Tail($f, $n) { if (Test-Path $f) { return ((Get-Content $f -Tail $n -ErrorAction SilentlyContinue) -join "`n") } else { return '' } }
function UpdateDb {
  $u = $cfg.sqlUrl; if (-not $u) { throw 'sqlUrl missing - run the setup again' }
  $f = "$Root\server.sql"
  Invoke-WebRequest -Uri ($u + '?v=' + [DateTime]::Now.Ticks) -OutFile $f -UseBasicParsing -TimeoutSec 120
  $out = & "$Root\pgsql\bin\psql.exe" -h 127.0.0.1 -p $cfg.pgPort -U postgres -d sho3eb -v ON_ERROR_STOP=1 -q -f $f 2>&1
  $code = $LASTEXITCODE
  & "$Root\pgsql\bin\psql.exe" -h 127.0.0.1 -p $cfg.pgPort -U postgres -d sho3eb -q -c "notify pgrst, 'reload schema'" 2>&1 | Out-Null
  if ($code -ne 0) { throw ('schema error: ' + (($out | Out-String).Trim() | Select-Object -Last 1)) }
  Log 'db: schema updated'
  return 'schema updated'
}
function SelfUpdate($force) {
  $u = $cfg.runnerUrl; if (-not $u) { return 'runnerUrl missing' }
  $tmp = "$Root\run.new.ps1"
  Invoke-WebRequest -Uri ($u + '?v=' + [DateTime]::Now.Ticks) -OutFile $tmp -UseBasicParsing -TimeoutSec 60
  $head = (Get-Content $tmp -TotalCount 1)
  $v = 0; if ($head -match 'RUNNER_VERSION:\s*(\d+)') { $v = [int]$Matches[1] }
  if ($v -le 0) { Remove-Item $tmp -Force; return 'invalid runner file' }
  if (-not $force -and $v -le $RunnerVer) { Remove-Item $tmp -Force; return ('already latest v' + $RunnerVer) }
  Move-Item $tmp "$Root\run.ps1" -Force
  Log ('runner: updated to v' + $v + ', restarting')
  Start-Process -FilePath 'powershell.exe' -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Root + '\run.ps1"') -WindowStyle Hidden
  return ('updated to v' + $v)
}
function Status { return @{ pg_ok = $S.pgOk; api_ok = $S.apiOk; tunnel_ok = $S.tunOk; url = $S.url; heals = $S.heals; last_heal = $S.lastHeal; tunnel_restarts = $S.tunRestarts } }
function RunCmd($c) {
  $res = $null; $ok = $true
  try {
    switch ($c.cmd) {
      'repair' { StartDb; StartApi; StartTunnel 'manual repair'; $S.pgOk = PgOk; $S.apiOk = ApiOk $api; Heal 'manual repair'; $res = Status }
      'restart_tunnel' { StartTunnel 'manual'; $res = Status }
      'restart_api' { StartApi; $S.apiOk = ApiOk $api; $res = Status }
      'restart_db' { StartDb; StartApi; $S.pgOk = PgOk; $S.apiOk = ApiOk $api; $res = Status }
      'backup' { $res = Backup }
      'update_db' { $res = UpdateDb }
      'update_runner' { $res = SelfUpdate $true }
      'logs' { $res = @{ run = (Tail "$Root\logs\run.log" 60); tunnel = (Tail $tlog 15); api = (Tail "$Root\logs\api.err.log" 15); backups = ((Get-ChildItem "$Root\backups\*.dump" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 7 | ForEach-Object { $_.Name + '  ' + [math]::Round($_.Length / 1MB, 2) + ' MB' }) -join "`n") } }
      'reboot' { $res = 'rebooting in 20 seconds' }
      default { $ok = $false; $res = 'unknown command' }
    }
  } catch { $ok = $false; $res = ('' + $_) }
  try { MainRpc 'erp_server_cmd_done' @{ _code = $cfg.code; _secret = $cfg.secret; _id = $c.id; _ok = $ok; _result = @{ v = $res } } | Out-Null } catch { Log ('cmd report error: ' + $_) }
  Log ('cmd ' + $c.cmd + ' ok=' + $ok)
  if ($c.cmd -eq 'reboot' -and $ok) { Start-Sleep 3; shutdown.exe /r /t 20 /c "Sho3eb server restart requested from the admin panel" }
  if ($c.cmd -eq 'update_runner' -and $ok -and ('' + $res) -like 'updated*') { exit 0 }
}
function Beat {
  $os = Get-CimInstance Win32_OperatingSystem
  $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
  $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
  $db = & "$Root\pgsql\bin\psql.exe" -h 127.0.0.1 -p $cfg.pgPort -U postgres -d sho3eb -t -A -c "select pg_database_size('sho3eb')" 2>$null
  $dbn = 0; [double]::TryParse(("" + $db).Trim(), [ref]$dbn) | Out-Null
  $lb = Get-ChildItem "$Root\backups\*.dump" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  $specs = @{
    host = $env:COMPUTERNAME; os = $os.Caption; cpu = ("" + $cpu.Name).Trim(); cores = $cpu.NumberOfLogicalProcessors
    ram_gb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1); ram_free_gb = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
    disk_total_gb = [math]::Round($disk.Size / 1GB, 1); disk_free_gb = [math]::Round($disk.FreeSpace / 1GB, 1)
    db_mb = [math]::Round($dbn / 1MB, 1); boot = $os.LastBootUpTime.ToString('s'); api = $S.apiOk; api_port = $cfg.apiPort
    pg_ok = $S.pgOk; api_ok = $S.apiOk; tunnel_ok = $S.tunOk; runner = $RunnerVer; heals = $S.heals; last_heal = $S.lastHeal; last_err = $S.lastErr
    tunnel_restarts = $S.tunRestarts; runner_started = $S.started.ToString('s'); last_backup = $(if ($lb) { $lb.LastWriteTime.ToString('s') } else { '' })
  }
  $u = $(if ($S.tunOk) { $S.url } else { '' })
  Set-Content -Path "$Root\current-url.txt" -Value $u
  MainRpc 'erp_server_beat' @{ _code = $cfg.code; _secret = $cfg.secret; _url = $u; _specs = $specs } | Out-Null
  $S.lastBeat = Get-Date
  try { $cmds = MainRpc 'erp_server_cmd_take' @{ _code = $cfg.code; _secret = $cfg.secret }; foreach ($c in @($cmds)) { if ($c -and $c.cmd) { RunCmd $c } } } catch { if (('' + $_) -notmatch 'erp_server_cmd_take|PGRST202|404') { Log ('cmd poll error: ' + $_) } }
}

# only one runner at a time
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -ne $PID -and ('' + $_.CommandLine) -like '*Sho3ebServer\run.ps1*' } | ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }
Log ('runner v' + $RunnerVer + ' started')
while ($true) {
  try {
    # 1) database
    $S.pgOk = PgOk
    if (-not $S.pgOk) { $S.pgFail++; Start-Service -Name 'sho3eb-pg' -ErrorAction SilentlyContinue; if ($S.pgFail -ge 3) { StartDb; Heal 'database restarted'; $S.pgFail = 0 } ; $S.pgOk = PgOk } else { $S.pgFail = 0 }
    # 2) local API
    if (-not (Get-Process postgrest -ErrorAction SilentlyContinue)) { StartApi; Heal 'api started' }
    $S.apiOk = ApiOk $api
    if (-not $S.apiOk) { $S.apiFail++; if ($S.apiFail -ge 2) { StartApi; Heal 'api restarted'; $S.apiFail = 0; $S.apiOk = ApiOk $api } } else { $S.apiFail = 0 }
    # 3) public link (Cloudflare tunnel)
    if (-not (Get-Process cloudflared -ErrorAction SilentlyContinue)) { StartTunnel 'process not running'; Heal 'tunnel started' }
    else {
      $u = TunUrl; if ($u) { $S.url = $u }
      $S.tunOk = $(if ($S.url) { ApiOk $S.url } else { $false })
      if ($S.tunOk) { $S.tunFail = 0; $S.lastErr = '' }
      else {
        $S.tunFail++
        $age = ((Get-Date) - $S.tunStart).TotalSeconds
        $since = ((Get-Date) - $S.lastTunRestart).TotalSeconds
        $wait = $(if ($S.tunRestarts -gt 8) { 600 } elseif ($S.tunRestarts -gt 4) { 240 } else { 90 })
        if (((TunDead) -or ($S.tunFail -ge 3 -and $age -gt 90)) -and $since -gt $wait) {
          if (NetOk) { StartTunnel ($(if (TunDead) { 'tunnel expired on Cloudflare' } else { 'public link not answering' })); Heal 'tunnel replaced' }
          else { $S.lastErr = 'no internet connection' }
        }
      }
      if ($S.tunOk -and ((Get-Date) - $S.lastTunRestart).TotalMinutes -gt 30) { $S.tunRestarts = 0 }
    }
    # 4) heartbeat + remote commands (every minute)
    if (((Get-Date) - $S.lastBeat).TotalSeconds -ge 55) { try { Beat } catch { $S.lastErr = ('heartbeat: ' + $_); Log ('error: heartbeat ' + $_) } }
    # 5) daily backup + daily self-update check
    $d = (Get-Date).ToString('yyyy-MM-dd')
    if ($d -ne $S.lastBackup -and (Get-Date).Hour -ge 2) { if (-not (Get-ChildItem "$Root\backups\sho3eb-$d*.dump" -ErrorAction SilentlyContinue)) { Backup | Out-Null }; $S.lastBackup = $d }
    if (((Get-Date) - $S.lastUpdChk).TotalHours -ge 24) { $S.lastUpdChk = Get-Date; try { $r = SelfUpdate $false; if (('' + $r) -like 'updated*') { exit 0 } } catch {} }
  } catch { $S.lastErr = ('' + $_); Log ('error: ' + $_) }
  Start-Sleep 30
}
