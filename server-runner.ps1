# RUNNER_VERSION: 14
# ============================================================
# Sho3eb ERP - server runner (keeps the local server healthy)
# - PostgreSQL service, PostgREST API and the Cloudflare tunnel are checked every 30 seconds
# - The public link is tested from outside; a dead tunnel ("Tunnel not found") is replaced automatically
# - Heartbeat every minute with health + specs; remote maintenance commands from the admin panel
# - Daily backup (14 days kept), log rotation, self-update
# - Survives sleep / closing the laptop lid: detects the wake-up and rebuilds the database link, API and public link at once
# ============================================================
$ErrorActionPreference = 'Continue'
$Root = 'C:\Sho3ebServer'
$RunnerVer = 14
$cfg = Get-Content "$Root\config.json" -Raw | ConvertFrom-Json
$env:PATH = "$Root\pgsql\bin;$env:PATH"
$env:PGPASSWORD = $cfg.pgPass
$env:PGOPTIONS = '-c client_min_messages=warning'
$tlog = "$Root\logs\tunnel.log"
$api = 'http://127.0.0.1:' + $cfg.apiPort
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
$S = @{ relayOk = $false; relayErr = ''; relayFail = 0; relayProc = $null; relayStart = [DateTime]::MinValue; netDownAt = [DateTime]::MinValue; lastBackup = ''; tunFail = 0; apiFail = 0; pgFail = 0; heals = 0; lastHeal = ''; lastErr = ''; tunStart = [DateTime]::MinValue; lastTunRestart = [DateTime]::MinValue; tunRestarts = 0; url = ''; tunOk = $false; apiOk = $false; pgOk = $false; lastBeat = [DateTime]::MinValue; lastUpdChk = [DateTime]::MinValue; lastCfgChk = [DateTime]::MinValue; lastGuardDl = [DateTime]::MinValue; dnsNote = ''; lastGuardChk = [DateTime]::MinValue; myCode = ''; started = (Get-Date); lastLoop = (Get-Date); wakes = 0; lastWake = '' }

$script:Recent = New-Object System.Collections.Generic.List[string]
function Log($t) {
  $line = (Get-Date).ToString('s') + ' ' + $t
  $script:Recent.Add($line); if ($script:Recent.Count -gt 80) { $script:Recent.RemoveAt(0) }
  $f = "$Root\logs\runner.log"
  try { if ((Test-Path $f) -and (Get-Item $f).Length -gt 2MB) { Move-Item $f "$f.1" -Force } } catch {}
  try { [IO.File]::AppendAllText($f, $line + "`r`n") } catch {}
}
function MainRpc($fn, $obj) {
  $body = $obj | ConvertTo-Json -Depth 8 -Compress
  Invoke-RestMethod -Method Post -TimeoutSec 25 -Uri ($cfg.main + '/rest/v1/rpc/' + $fn) -Headers @{ apikey = $cfg.mainKey; Authorization = ('Bearer ' + $cfg.mainKey) } -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body))
}
function ApiOk($base, $tag) {
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Method Get -TimeoutSec 20 -Uri ($base + '/') -Headers @{ Accept = 'application/openapi+json' }
    if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 500) { return $true }
    $S[$tag + 'Err'] = ('HTTP ' + $r.StatusCode); return $false
  } catch {
    $m = '' + $_.Exception.Message
    $sc = 0; try { if ($_.Exception.Response) { $sc = [int]$_.Exception.Response.StatusCode; $m = 'HTTP ' + $sc + ' ' + $m } } catch {}
    if ($sc -ge 400 -and $sc -lt 500) { return $true }   # PostgREST answered (only the document was refused) = the link works
    if ($m.Length -gt 200) { $m = $m.Substring(0, 200) }
    $S[$tag + 'Err'] = $m; return $false
  }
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
  $proto = $(if (($S.tunRestarts % 3) -eq 2) { 'quic' } else { 'http2' })
  Start-Process -FilePath "$Root\bin\cloudflared.exe" -ArgumentList @('tunnel', '--no-autoupdate', '--protocol', $proto, '--edge-ip-version', 'auto', '--url', $api, '--logfile', ('"' + $tlog + '"')) -WindowStyle Hidden
  $S.tunStart = Get-Date; $S.lastTunRestart = Get-Date; $S.tunRestarts++; $S.url = ''; $S.tunFail = 0
  Log ('tunnel: (re)started - ' + $why)
  for ($i = 0; $i -lt 25; $i++) { Start-Sleep 3; $u = TunUrl; if ($u) { $S.url = $u; break } }
  if ($S.url) { Start-Sleep 12; $S.tunOk = TunCheck $S.url; Log ('tunnel: new link ' + $S.url + ' ok=' + $S.tunOk + ' ' + $S.dnsNote) }
}
# public-link check that survives a slow/negative-caching local DNS (new trycloudflare names often fail to resolve locally for minutes)
# public existence of the link: Cloudflare's own DNS (DoH over HTTPS, works even when port 53 is blocked) answers at once for a live quick tunnel
function TunPublic($u) {
  if (-not $u) { return 'none' }
  $h = ([uri]$u).Host
  foreach ($q in @(('https://cloudflare-dns.com/dns-query?name=' + $h + '&type=A'), ('https://dns.google/resolve?name=' + $h + '&type=A'))) {
    try { $j = Invoke-RestMethod -Uri $q -Headers @{ accept = 'application/dns-json' } -TimeoutSec 10 -ErrorAction Stop; if ($j.Status -eq 3) { return 'missing' }; if ($j.Answer) { return 'ok' } } catch {}
  }
  return 'unknown'
}
function TunRegistered { if (Test-Path $tlog) { return [bool](Select-String -Path $tlog -Pattern 'Registered tunnel connection' -Quiet) }; return $false }
function TunCheck($u) {
  if (-not $u) { $S['tunErr'] = 'no public link in tunnel.log yet'; return $false }
  if (ApiOk $u 'tun') { return $true }
  if (('' + $S['tunErr']) -match 'could not be resolved|No such host|remote name|nodename') {
    try { Clear-DnsClientCache } catch {}
    if (ApiOk $u 'tun') { return $true }
    $h = ([uri]$u).Host; $ip = ''
    foreach ($dns in @('1.1.1.1', '8.8.8.8')) {
      if ($ip) { break }
      try { $r = Resolve-DnsName -Name $h -Server $dns -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1; if ($r) { $ip = '' + $r.IPAddress } } catch {}
    }
    if ($ip) {
      $cu = Join-Path $env:SystemRoot 'System32\curl.exe'
      if (Test-Path $cu) {
        $code = & $cu -s -o NUL -w '%{http_code}' --max-time 20 --resolve ($h + ':443:' + $ip) ('https://' + $h + '/') 2>$null
        if (('' + $code) -match '^[234][0-9][0-9]$') { $S['tunErr'] = ''; $S.dnsNote = 'local DNS slow - verified through public DNS'; return $true }
      }
    }
    $pub = TunPublic $u
    if ($pub -eq 'missing' -and ((Get-Date) - $S.tunStart).TotalSeconds -gt 1500) { $S['tunErr'] = 'the link does not exist on Cloudflare (NXDOMAIN) - tunnel is not connected'; $S.dnsNote = ''; return $false }
    if ((TunRegistered)) { $S['tunErr'] = ''; $S.dnsNote = $(if ($pub -eq 'missing') { 'new link registered - Cloudflare is still publishing its name (can take 10-20 minutes)' } else { 'local DNS cannot resolve the new link yet - tunnel is registered with Cloudflare' }); return $true }
  }
  return $false
}
# ---- permanent free link through the Oracle server: an outbound SSH reverse tunnel to S6, published by S6's Caddy at
#      https://<S6 sslip domain>/relay/<code> (fixed address, no Cloudflare name publishing, survives internet drops)
$RelayDir = "$Root\relay"; $RelayKey = "$RelayDir\id_ed25519"; $RelayCfgF = "$RelayDir\relay.json"
function RelaySsh { $p = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'; if (Test-Path $p) { return $p }; return '' }
function RelayKeyFix {
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  & icacls.exe $RelayKey /inheritance:r | Out-Null
  & icacls.exe $RelayKey /grant:r ('*S-1-5-18:F') ('*S-1-5-32-544:F') ($me + ':F') | Out-Null
}
function RelayKeyEnsure {
  if (-not (Test-Path $RelayDir)) { New-Item -ItemType Directory -Path $RelayDir -Force | Out-Null }
  if (-not (Test-Path $RelayKey)) {
    $kg = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe'; if (-not (Test-Path $kg)) { $S.relayErr = 'Windows OpenSSH client is not installed'; return '' }
    & $kg -q -t ed25519 -N '""' -C ('sho3eb-' + $cfg.code) -f $RelayKey 2>&1 | Out-Null
    if (-not (Test-Path $RelayKey)) { $S.relayErr = 'could not create the relay key'; return '' }
    RelayKeyFix; Log 'relay: key created'
  }
  if (Test-Path ($RelayKey + '.pub')) { return ((Get-Content ($RelayKey + '.pub') -Raw).Trim()) }
  return ''
}
function RelayCfg { if (Test-Path $RelayCfgF) { try { return (Get-Content $RelayCfgF -Raw | ConvertFrom-Json) } catch {} }; return $null }
function RelayStop { if ($S.relayProc) { try { Stop-Process -Id $S.relayProc.Id -Force -ErrorAction SilentlyContinue } catch {} }; $S.relayProc = $null; Get-CimInstance Win32_Process -Filter "name='ssh.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*sho3ebrelay*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
function RelayStart($rc) {
  $ssh = RelaySsh; if (-not $ssh) { $S.relayErr = 'Windows OpenSSH client is not installed'; return }
  RelayStop; RelayKeyFix
  $a = @('-N', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new', '-o', ('UserKnownHostsFile=' + $RelayDir + '\known_hosts'), '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=3', '-o', 'ExitOnForwardFailure=yes', '-o', 'ConnectTimeout=20', '-i', $RelayKey, '-R', ('127.0.0.1:' + $rc.port + ':127.0.0.1:' + $cfg.apiPort), ($rc.user + '@' + $rc.host))
  $S.relayProc = Start-Process -FilePath $ssh -ArgumentList $a -NoNewWindow -PassThru -RedirectStandardError "$RelayDir\ssh.err.log"
  $S.relayStart = Get-Date; Log ('relay: ssh started to ' + $rc.host + ' (port ' + $rc.port + ')')
}
function RelayEnsure {
  $rc = RelayCfg; if (-not $rc) { $S.relayOk = $false; return }
  $alive = $false; if ($S.relayProc) { try { $alive = -not $S.relayProc.HasExited } catch {} }
  if (-not $alive) { RelayStart $rc; Start-Sleep 6 }
  if (ApiOk $rc.url 'relay') { if (-not $S.relayOk) { Log ('relay: live at ' + $rc.url) }; $S.relayOk = $true; $S.relayFail = 0; $S.relayErr = '' }
  else {
    $S.relayOk = $false; $S.relayFail++; $e = ''; try { $e = (Get-Content "$RelayDir\ssh.err.log" -Tail 3 -ErrorAction SilentlyContinue) -join ' ' } catch {}
    $S.relayErr = ('' + $S['relayErr'] + ' ' + $e).Trim(); if ($S.relayErr.Length -gt 300) { $S.relayErr = $S.relayErr.Substring(0, 300) }
    if ($S.relayFail -ge 3 -and ((Get-Date) - $S.relayStart).TotalSeconds -gt 60) { RelayStart $rc; $S.relayFail = 0 }
  }
}
function Q($sql) { $o = & "$Root\pgsql\bin\psql.exe" -h 127.0.0.1 -p $cfg.pgPort -U postgres -d sho3eb -t -A -q -c $sql 2>&1; return ((($o | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) | Out-String).Trim()) }
# the database must know which server it is (erp_srv_cfg) - a wrong code makes every login answer "MOVED"
function FixConfig {
  $res = @()
  $want = ('' + $cfg.code); $sec = ('' + $cfg.secret)
  if ($want -notmatch '^S\d+$') { return 'config.json has an invalid code: ' + $want }
  $cur = Q "select coalesce((select v from erp_srv_cfg where k='code'),'')"
  $curSec = Q "select coalesce((select v from erp_srv_cfg where k='secret'),'')"
  if ($cur -ne $want) { Q ("insert into erp_srv_cfg(k,v) values('code','" + $want + "') on conflict(k) do update set v=excluded.v") | Out-Null; $res += ('server code fixed: ' + $cur + ' -> ' + $want); Log ('config: server code fixed ' + $cur + ' -> ' + $want); Heal 'server code fixed' }
  if ($curSec -ne $sec) { Q ("insert into erp_srv_cfg(k,v) values('secret','" + $sec.Replace("'", "''") + "') on conflict(k) do update set v=excluded.v") | Out-Null; $res += 'server secret fixed'; Log 'config: server secret fixed'; Heal 'server secret fixed' }
  $S.myCode = Q "select coalesce((select v from erp_srv_cfg where k='code'),'')"
  $stuck = Q "select count(*) from erp_companies where server_code='MOVING'"
  if ($res.Count -eq 0) { $res += ('server code and secret are correct (' + $S.myCode + ')') }
  $res += ('companies stuck in MOVING: ' + $stuck)
  $res += ('companies: ' + (Q "select string_agg(name || ' [' || coalesce(server_code,'-') || '] ' || (select count(*) from erp_docs d where d.company_id=c.id), ' | ') from erp_companies c"))
  return ($res -join "`n")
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
  KillStuck | Out-Null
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
# a runner file is accepted only if PowerShell can parse it AND it is complete (ends with the RUNNER_END marker)
function ScriptOk($f, $needEnd) {
  if (-not (Test-Path $f)) { return $false }
  $tk = $null; $er = $null
  try { [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tk, [ref]$er) } catch { return $false }
  if ($er -and $er.Count -gt 0) { return $false }
  $t = [IO.File]::ReadAllText($f)
  if ($t -notmatch '(RUNNER|GUARD)_VERSION:\s*\d+') { return $false }
  $last = (($t.TrimEnd()) -split "`n")[-1].Trim()
  if ($needEnd -and $last -notmatch '^#\s*(RUNNER|GUARD)_END$') { return $false }
  return $true
}
function SelfUpdate($force) {
  $u = $cfg.runnerUrl; if (-not $u) { return 'runnerUrl missing' }
  $tmp = "$Root\run.new.ps1"
  Invoke-WebRequest -Uri ($u + '?v=' + [DateTime]::Now.Ticks) -OutFile $tmp -UseBasicParsing -TimeoutSec 60
  $head = (Get-Content $tmp -TotalCount 1)
  $v = 0; if ($head -match 'RUNNER_VERSION:\s*(\d+)') { $v = [int]$Matches[1] }
  if ($v -le 0) { Remove-Item $tmp -Force; return 'invalid runner file' }
  if (-not $force -and $v -le $RunnerVer) { Remove-Item $tmp -Force; return ('already latest v' + $RunnerVer) }
  if (-not (ScriptOk $tmp $true)) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; Log ('runner: downloaded v' + $v + ' is damaged - update refused, keeping v' + $RunnerVer); return ('refused: downloaded runner v' + $v + ' is damaged (kept v' + $RunnerVer + ')') }
  Copy-Item "$Root\run.ps1" "$Root\run.prev.ps1" -Force -ErrorAction SilentlyContinue
  Move-Item $tmp "$Root\run.ps1" -Force
  Log ('runner: updated to v' + $v + ' (previous copy kept as run.prev.ps1), the scheduled task restarts it within a minute')
  return ('updated to v' + $v)
}
# independent guard: a second scheduled task that repairs/restarts the runner and accepts remote commands even when the runner is dead
function EnsureGuard($force) {
  $gf = "$Root\guard.ps1"; $msg = @()
  $gu = ''; if ($cfg.runnerUrl) { $gu = ($cfg.runnerUrl -replace 'server-runner\.ps1$', 'server-guard.ps1') }
  $cur = 0; if (Test-Path $gf) { $h = Get-Content $gf -TotalCount 1; if ($h -match 'GUARD_VERSION:\s*(\d+)') { $cur = [int]$Matches[1] } }
  if ($gu -and ($force -or $cur -eq 0 -or -not (ScriptOk $gf $true) -or ((Get-Date) - $S.lastGuardDl).TotalHours -ge 24)) {
    $S.lastGuardDl = Get-Date
    try {
      $tmp = "$Root\guard.new.ps1"
      Invoke-WebRequest -Uri ($gu + '?v=' + [DateTime]::Now.Ticks) -OutFile $tmp -UseBasicParsing -TimeoutSec 60
      $nv = 0; $h = Get-Content $tmp -TotalCount 1; if ($h -match 'GUARD_VERSION:\s*(\d+)') { $nv = [int]$Matches[1] }
      if ((ScriptOk $tmp $true) -and ($force -or $nv -gt $cur -or -not (ScriptOk $gf $true))) { Move-Item $tmp $gf -Force; $msg += ('guard v' + $nv + ' installed') } else { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
    } catch { $msg += ('guard download: ' + $_) }
  }
  if (Test-Path $gf) {
    $gt = Get-ScheduledTask -TaskName 'Sho3eb Guard' -ErrorAction SilentlyContinue
    if ($force -or -not $gt) {
      try {
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $gf + '"')
        $t1 = New-ScheduledTaskTrigger -AtStartup
        $t2 = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 3) -RepetitionDuration (New-TimeSpan -Days 3650)
        $pr = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $st = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
        Register-ScheduledTask -TaskName 'Sho3eb Guard' -Action $act -Trigger @($t1, $t2) -Principal $pr -Settings $st -Force | Out-Null
        $msg += 'guard task registered'
      } catch { $msg += ('guard task: ' + $_) }
    } elseif ($gt.State -eq 'Disabled') { try { Enable-ScheduledTask -TaskName 'Sho3eb Guard' | Out-Null; $msg += 'guard task enabled' } catch {} }
  }
  if ($msg.Count) { Log ('guard: ' + ($msg -join '; ')) }
  return ($(if ($msg.Count) { $msg -join '; ' } else { 'guard ok' }))
}
function Status { return @{ pg_ok = $S.pgOk; api_ok = $S.apiOk; tunnel_ok = $S.tunOk; url = $S.url; heals = $S.heals; last_heal = $S.lastHeal; tunnel_restarts = $S.tunRestarts } }
function Diag($a) {
  $r = [ordered]@{}
  $r.docs = Q "set statement_timeout='60s'; select count(*) || ' rows, ' || pg_size_pretty(pg_total_relation_size('erp_docs')) from erp_docs"
  $r.collections = Q "set statement_timeout='60s'; select string_agg(c || '=' || n || ' (' || s || ')', ' | ') from (select collection c, count(*) n, pg_size_pretty(sum(pg_column_size(data))::bigint) s from erp_docs group by 1 order by count(*) desc limit 20) x"
  $r.indexes = Q "select string_agg(indexdef, ' | ') from pg_indexes where tablename='erp_docs'"
  $r.active = Q "select string_agg(pid || ' ' || coalesce(extract(epoch from now()-query_start)::int,0) || 's ' || state || ' ' || left(regexp_replace(query, '\s+', ' ', 'g'), 90), ' || ') from pg_stat_activity where datname=current_database() and pid<>pg_backend_pid() and state<>'idle'"
  $r.fn_new = Q "select coalesce(bool_or(position('materialized' in prosrc)>0),false) from pg_proc where proname='erp_site_items'"
  $r.roles = Q "select string_agg(rolname || ':' || coalesce(array_to_string(rolconfig, ','), '-'), ' | ') from pg_roles where rolname in ('anon','authenticated','authenticator')"
  $r.webcache = Q "select string_agg(c.name || '=' || pg_size_pretty(pg_column_size(d.data)::bigint), ' | ') from erp_docs d join erp_companies c on c.id=d.company_id where d.collection='kv' and d.id in ('webcache','website')"
  $cid = Q "select id from erp_companies where id in (select company_id from erp_docs where collection='kv' and id='website') limit 1"
  if ($cid) {
    $r.t_items = Q ("set statement_timeout='90s'; select n || ' items in ' || (extract(epoch from clock_timestamp()-t0)*1000)::int || ' ms' from (select clock_timestamp() t0) a, lateral (select count(*) n from erp_site_items('" + $cid + "'::uuid, (select data->'v' from erp_docs where company_id='" + $cid + "'::uuid and collection='kv' and id='website'))) b")
    $r.t_list = Q ("set statement_timeout='90s'; select length(x::text) || ' chars in ' || (extract(epoch from clock_timestamp()-t0)*1000)::int || ' ms' from (select clock_timestamp() t0) a, lateral (select erp_site_list('" + $cid + "'::uuid, jsonb_build_object('lim',2)) x) b")
    $r.t_get2 = Q ("set statement_timeout='90s'; select length(x::text) || ' chars in ' || (extract(epoch from clock_timestamp()-t0)*1000)::int || ' ms' from (select clock_timestamp() t0) a, lateral (select erp_site_get2('" + $cid + "'::uuid) x) b")
  }
  return $r
}
function KillStuck {
  $n = Q "select count(pg_terminate_backend(pid)) from pg_stat_activity where datname=current_database() and pid<>pg_backend_pid() and backend_type='client backend' and state<>'idle' and query_start < now()-interval '60 seconds'"
  Log ('db: stopped ' + $n + ' stuck requests')
  return ('stopped ' + $n + ' stuck requests')
}
function RunCmd($c) {
  $res = $null; $ok = $true
  try {
    switch ($c.cmd) {
      'repair' { StartDb; StartApi; StartTunnel 'manual repair'; $S.pgOk = PgOk; $S.apiOk = ApiOk $api 'api'; Heal 'manual repair'; $res = Status }
      'restart_tunnel' { StartTunnel 'manual'; $res = Status }
      'relay_key' { $res = @{ pub = (RelayKeyEnsure); err = $S.relayErr } }
      'relay_on' { $pub = RelayKeyEnsure; $o = @{ host = ('' + $c.args.host); user = ('' + $c.args.user); port = [int]$c.args.port; url = ('' + $c.args.url) }; if ($o.host -notmatch '^[0-9a-zA-Z.-]+$' -or $o.user -notmatch '^[a-z0-9_-]+$' -or $o.port -lt 1024 -or $o.url -notmatch '^https://') { throw 'bad relay settings' }; ($o | ConvertTo-Json -Compress) | Set-Content -Path $RelayCfgF -Encoding ASCII; $S.relayFail = 0; RelayStart (RelayCfg); Start-Sleep 8; RelayEnsure; $res = @{ relay_ok = $S.relayOk; relay_err = $S.relayErr; url = $o.url } }
      'relay_off' { RelayStop; Remove-Item $RelayCfgF -Force -ErrorAction SilentlyContinue; $S.relayOk = $false; $res = 'relay stopped' }
      'restart_api' { StartApi; $S.apiOk = ApiOk $api 'api'; $res = Status }
      'restart_db' { StartDb; StartApi; $S.pgOk = PgOk; $S.apiOk = ApiOk $api 'api'; $res = Status }
      'backup' { $res = Backup }
      'update_db' { $res = UpdateDb }
      'update_runner' { $res = SelfUpdate $true }
      'fix_config' { $res = FixConfig }
      'install_guard' { $res = EnsureGuard $true }
      'power' { $res = EnsurePower }
      'compact' { $b = Q "select pg_database_size('sho3eb')"; Q 'VACUUM (FULL, ANALYZE) erp_docs' | Out-Null; Q 'VACUUM ANALYZE' | Out-Null; $a = Q "select pg_database_size('sho3eb')"; $res = ('database compacted: ' + [math]::Round([double]$b / 1MB, 1) + ' MB -> ' + [math]::Round([double]$a / 1MB, 1) + ' MB'); Log $res; $S.lastBeat = [DateTime]::MinValue }
      'logs' { $res = @{ run = ($script:Recent -join "`n"); state = ('url=' + $S.url + ' | api=' + $S.apiOk + ' ' + $S['apiErr'] + ' | tunnel=' + $S.tunOk + ' ' + $S['tunErr']); tunnel = (Tail $tlog 25); tunnel_old = (Tail "$tlog.old" 10); api = (Tail "$Root\logs\api.err.log" 15); backups = ((Get-ChildItem "$Root\backups\*.dump" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 7 | ForEach-Object { $_.Name + '  ' + [math]::Round($_.Length / 1MB, 2) + ' MB' }) -join "`n") } }
      'diag' { $res = Diag $c.args }
      'kill_stuck' { $res = KillStuck }
      'purge' { $cid = '' + $c.args.company; if ($cid -notmatch '^[0-9a-fA-F-]{36}$') { throw 'bad company id' }; $spec = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($c.args.spec | ConvertTo-Json -Compress -Depth 6))); $res = Q ("set statement_timeout='600s'; select erp_purge_data('" + $cid + "'::uuid, convert_from(decode('" + $spec + "','base64'),'UTF8')::jsonb)::text"); Log ('purge ' + $cid + ' -> ' + $res) }
      'reboot' { $res = 'rebooting in 20 seconds' }
      default { $ok = $false; $res = 'unknown command' }
    }
  } catch { $ok = $false; $res = ('' + $_) }
  try { MainRpc 'erp_server_cmd_done' @{ _code = $cfg.code; _secret = $cfg.secret; _id = $c.id; _ok = $ok; _result = @{ v = $res } } | Out-Null } catch { Log ('cmd report error: ' + $_) }
  Log ('cmd ' + $c.cmd + ' ok=' + $ok)
  if ($c.cmd -eq 'reboot' -and $ok) { Start-Sleep 3; shutdown.exe /r /t 20 /c "Sho3eb server restart requested from the admin panel" }
  if ($c.cmd -eq 'update_runner' -and $ok -and ('' + $res) -like 'updated*') { exit 3 }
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
    pg_ok = $S.pgOk; api_ok = $S.apiOk; tunnel_ok = $S.tunOk; runner = $RunnerVer; guard = $(if (Test-Path "$Root\guard.ps1") { $gh = Get-Content "$Root\guard.ps1" -TotalCount 1; if ($gh -match 'GUARD_VERSION:\s*(\d+)') { [int]$Matches[1] } else { 0 } } else { 0 }); heals = $S.heals; last_heal = $S.lastHeal; last_err = $(if ($S.lastErr) { $S.lastErr } elseif (-not $S.apiOk) { 'api: ' + $S['apiErr'] } elseif (-not $S.tunOk) { 'link: ' + $S['tunErr'] } else { '' })
    relay_ok = $S.relayOk; relay_err = $S.relayErr; relay_url = $(if ($rc0 = RelayCfg) { $rc0.url } else { '' }); relay_pub = $(if (Test-Path ($RelayKey + '.pub')) { (Get-Content ($RelayKey + '.pub') -Raw).Trim() } else { '' }); tunnel_restarts = $S.tunRestarts; wakes = $S.wakes; last_wake = $S.lastWake; dns_note = $S.dnsNote; my_code = $S.myCode; runner_started = $S.started.ToString('s'); last_backup = $(if ($lb) { $lb.LastWriteTime.ToString('s') } else { '' })
  }
  $u = $(if ($S.relayOk -and ($rc1 = RelayCfg)) { $rc1.url } elseif ($S.tunOk) { $S.url } else { '' })
  Set-Content -Path "$Root\current-url.txt" -Value $u
  MainRpc 'erp_server_beat' @{ _code = $cfg.code; _secret = $cfg.secret; _url = $u; _specs = $specs } | Out-Null
  $S.lastBeat = Get-Date
  try { $cmds = MainRpc 'erp_server_cmd_take' @{ _code = $cfg.code; _secret = $cfg.secret }; foreach ($c in @($cmds)) { if ($c -and $c.cmd) { RunCmd $c } } } catch { if (('' + $_) -notmatch 'erp_server_cmd_take|PGRST202|404') { Log ('cmd poll error: ' + $_) } }
}

# keep a laptop server awake on mains power: never sleep/hibernate on AC and do nothing when the lid is closed on AC
function EnsurePower {
  $pc = Join-Path $env:SystemRoot 'System32\powercfg.exe'; if (-not (Test-Path $pc)) { return 'powercfg not found' }
  try {
    & $pc /change standby-timeout-ac 0 2>&1 | Out-Null
    & $pc /change hibernate-timeout-ac 0 2>&1 | Out-Null
    & $pc /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 0 2>&1 | Out-Null
    & $pc /setacvalueindex SCHEME_CURRENT SUB_SLEEP HYBRIDSLEEP 0 2>&1 | Out-Null
    & $pc /setactive SCHEME_CURRENT 2>&1 | Out-Null
    # network adapters must not be switched off to save power
    Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { try { Disable-NetAdapterPowerManagement -Name $_.Name -NoRestart -ErrorAction SilentlyContinue | Out-Null } catch {} }
    return 'power: no sleep on mains power, lid close = do nothing (on mains power)'
  } catch { return ('power settings error: ' + $_) }
}
# called when the computer wakes up (sleep, hibernate or lid opened): network sockets, the API pool and the quick tunnel are all stale
function OnWake($gap) {
  $S.wakes++; $S.lastWake = (Get-Date).ToString('s'); Log ('wake: computer resumed after ' + [int]$gap + ' s - rebuilding services')
  for ($i = 0; $i -lt 20; $i++) { if (NetOk) { break }; Start-Sleep 3 }
  try { Clear-DnsClientCache } catch {}
  $S.pgOk = PgOk; if (-not $S.pgOk) { Start-Service -Name 'sho3eb-pg' -ErrorAction SilentlyContinue; Start-Sleep 4; $S.pgOk = PgOk; if (-not $S.pgOk) { StartDb; $S.pgOk = PgOk } }
  StartApi; $S.apiOk = ApiOk $api 'api'
  $u = TunUrl; $ok = $false
  if ($u -and (Get-Process cloudflared -ErrorAction SilentlyContinue)) { for ($w = 0; $w -lt 8 -and -not $ok; $w++) { Start-Sleep 15; $ok = TunCheck $u } }
  $S.netDownAt = Get-Date
  if (-not $ok) { StartTunnel 'computer woke up from sleep' } else { $S.tunOk = $true; $S.url = $u }
  $S.tunFail = 0; $S.tunRestarts = 0; Heal 'services rebuilt after wake-up'
  $S.lastBeat = [DateTime]::MinValue
}

# only one runner at a time (named lock; a second copy simply exits)
$script:Lock = New-Object System.Threading.Mutex($false, 'Global\Sho3ebServerRunner')
$got = $false; try { $got = $script:Lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
if (-not $got) { exit 0 }
Log ('runner v' + $RunnerVer + ' started')
try { Log (EnsurePower) } catch {}
while ($true) {
  try { [IO.File]::WriteAllText("$Root\runner.alive", (Get-Date).ToString('s')) } catch {}
  # the loop sleeps 30 s: a much longer gap means the computer was asleep (lid closed / sleep / hibernate)
  $gap = ((Get-Date) - $S.lastLoop).TotalSeconds; $S.lastLoop = Get-Date
  if ($gap -gt 120) { try { OnWake $gap } catch { Log ('wake handling error: ' + $_) } }
  if (((Get-Date) - $S.lastGuardChk).TotalHours -ge 6) { $S.lastGuardChk = Get-Date; try { EnsureGuard $false | Out-Null } catch { Log ('guard check error: ' + $_) } }
  try {
    # 1) database
    $S.pgOk = PgOk
    if (-not $S.pgOk) { $S.pgFail++; Start-Service -Name 'sho3eb-pg' -ErrorAction SilentlyContinue; if ($S.pgFail -ge 3) { StartDb; Heal 'database restarted'; $S.pgFail = 0 } ; $S.pgOk = PgOk } else { $S.pgFail = 0 }
    # 2) local API
    if (-not (Get-Process postgrest -ErrorAction SilentlyContinue)) { StartApi; Heal 'api started' }
    $S.apiOk = ApiOk $api 'api'
    if (-not $S.apiOk) { Log ('api check failed: ' + $S['apiErr']); $S.apiFail++; if ($S.apiFail -ge 2) { StartApi; Heal 'api restarted'; $S.apiFail = 0; $S.apiOk = ApiOk $api 'api' } } else { $S.apiFail = 0 }
    # 3) public link (Cloudflare tunnel)
    if (-not (Get-Process cloudflared -ErrorAction SilentlyContinue)) { StartTunnel 'process not running'; Heal 'tunnel started' }
    else {
      $u = TunUrl; if ($u) { $S.url = $u }
      $S.tunOk = TunCheck $S.url
      if ($S.tunOk) { $S.tunFail = 0; $S.lastErr = '' }
      else {
        $S.tunFail++; Log ('public link check failed (' + $S.url + '): ' + $S['tunErr'])
        $age = ((Get-Date) - $S.tunStart).TotalSeconds
        $since = ((Get-Date) - $S.lastTunRestart).TotalSeconds
        $wait = $(if ($S.tunRestarts -gt 8) { 600 } elseif ($S.tunRestarts -gt 4) { 240 } else { 90 })
        $missing = (('' + $S['tunErr']) -match 'NXDOMAIN')
        $netNow = NetOk; if (-not $netNow) { $S.netDownAt = Get-Date }
        $calm = ((Get-Date) - $S.netDownAt).TotalSeconds -gt 300
        if (((TunDead) -or $missing -or ($S.tunFail -ge 6 -and $age -gt 90)) -and $since -gt $wait -and ($calm -or (TunDead))) {
          if ($netNow) { StartTunnel ($(if (TunDead) { 'tunnel expired on Cloudflare' } else { 'public link not answering' })); Heal 'tunnel replaced' }
          else { $S.lastErr = 'no internet connection - keeping the current link, cloudflared reconnects it by itself' }
        }
      }
      if ($S.tunOk -and ((Get-Date) - $S.lastTunRestart).TotalMinutes -gt 30) { $S.tunRestarts = 0 }
    }
    # 3a) permanent relay link through the Oracle server (when configured)
    try { RelayEnsure } catch { $S.relayErr = ('' + $_); Log ('relay error: ' + $_) }
    # 3b) configuration integrity (at start and every hour)
    if ($S.pgOk -and ((Get-Date) - $S.lastCfgChk).TotalMinutes -ge 60) { $S.lastCfgChk = Get-Date; try { FixConfig | Out-Null } catch { Log ('config check error: ' + $_) } }
    # 4) heartbeat + remote commands (every minute)
    if (((Get-Date) - $S.lastBeat).TotalSeconds -ge 55) { try { Beat } catch { $S.lastErr = ('heartbeat: ' + $_); Log ('error: heartbeat ' + $_) } }
    # 5) daily backup + daily self-update check
    $d = (Get-Date).ToString('yyyy-MM-dd')
    if ($d -ne $S.lastBackup -and (Get-Date).Hour -ge 2) { if (-not (Get-ChildItem "$Root\backups\sho3eb-$d*.dump" -ErrorAction SilentlyContinue)) { Backup | Out-Null }; $S.lastBackup = $d }
    if (((Get-Date) - $S.lastUpdChk).TotalHours -ge 24) { $S.lastUpdChk = Get-Date; try { $r = SelfUpdate $false; if (('' + $r) -like 'updated*') { exit 3 } } catch {} }
  } catch { $S.lastErr = ('' + $_); Log ('error: ' + $_) }
  $S.lastLoop = Get-Date
  for ($k = 0; $k -lt 6; $k++) { Start-Sleep 5; if (((Get-Date) - $S.lastLoop).TotalSeconds -gt 90) { break } }
}
# RUNNER_END
