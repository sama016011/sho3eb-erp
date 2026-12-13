# ============================================================
# Sho3eb ERP - local server setup for Windows 10/11
# Installs: PostgreSQL 16 (service) + PostgREST (API) + Cloudflare tunnel (HTTPS link)
# Starts automatically with Windows, reports status every minute, daily backup.
# Safe to run again (repair / update).
# ============================================================
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

$Code    = '{{CODE}}'
$Secret  = '{{SECRET}}'
$MainUrl = '{{MAIN_URL}}'
$MainKey = '{{MAIN_KEY}}'
$SqlUrl  = '{{SQL_URL}}'
$RunnerUrl = '{{RUNNER_URL}}'
$Root    = 'C:\Sho3ebServer'
$PgPort  = 5544
$ApiPort = 3000
$PgUrl   = 'https://get.enterprisedb.com/postgresql/postgresql-16.4-1-windows-x64.exe'
$CfUrl   = 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe'
$PgrstFallback = 'https://github.com/PostgREST/postgrest/releases/download/v12.2.3/postgrest-v12.2.3-windows-x64.zip'

function Step($n, $t) { Write-Host ''; Write-Host ("[$n/8] " + $t) -ForegroundColor Cyan }
function Ok($t) { Write-Host ('   OK  ' + $t) -ForegroundColor Green }
function RandPw { -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 28 | ForEach-Object { [char]$_ }) }

# ---- administrator rights ----
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Host 'Requesting administrator rights...' -ForegroundColor Yellow
  Start-Process -FilePath $env:SHO3EB_SCRIPT -Verb RunAs
  exit
}

Write-Host '==============================================' -ForegroundColor Yellow
Write-Host (' Sho3eb ERP Server Setup  -  server ' + $Code) -ForegroundColor Yellow
Write-Host '==============================================' -ForegroundColor Yellow

try {
  # ---------- 1. folders + config ----------
  Step 1 'Preparing folders and configuration'
  if ($Code -notmatch '^S\d+$') { throw ('Invalid server code: ' + $Code) }
  New-Item -ItemType Directory -Force -Path $Root, "$Root\bin", "$Root\backups", "$Root\logs" | Out-Null
  $cfgFile = "$Root\config.json"
  $cfg = $null
  if (Test-Path $cfgFile) { try { $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json } catch { $cfg = $null } }
  if (-not $cfg) { $cfg = [pscustomobject]@{ pgPass = (RandPw); authPass = (RandPw) } }
  foreach ($kv in @(@('code',$Code),@('secret',$Secret),@('main',$MainUrl),@('mainKey',$MainKey),@('pgPort',$PgPort),@('apiPort',$ApiPort),@('sqlUrl',$SqlUrl),@('runnerUrl',$RunnerUrl))) {
    $cfg | Add-Member -Force -NotePropertyName $kv[0] -NotePropertyValue $kv[1]
  }
  $cfg | ConvertTo-Json | Set-Content -Path $cfgFile -Encoding ASCII
  $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  icacls $cfgFile /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" 2>&1 | Out-Null
  $ErrorActionPreference = $eap
  Ok $Root

  # ---------- 2. PostgreSQL ----------
  Step 2 'PostgreSQL 16 database'
  $pgBin = "$Root\pgsql\bin"
  if (-not (Test-Path "$pgBin\psql.exe")) {
    $drive = Get-PSDrive -Name C
    if ($drive.Free -lt 3GB) { throw 'Not enough free space on C: (need at least 3 GB)' }
    Write-Host '   Downloading PostgreSQL (about 350 MB, please wait)...'
    $exe = "$env:TEMP\sho3eb-pg16.exe"
    Invoke-WebRequest -Uri $PgUrl -OutFile $exe -UseBasicParsing
    Write-Host '   Installing PostgreSQL (2-5 minutes)...'
    $pgArgs = "--mode unattended --unattendedmodeui none --superpassword `"$($cfg.pgPass)`" --serverport $PgPort --prefix `"$Root\pgsql`" --datadir `"$Root\pgdata`" --servicename sho3eb-pg --disable-components pgAdmin,stackbuilder"
    $p = Start-Process -FilePath $exe -ArgumentList $pgArgs -Wait -PassThru
    if (-not (Test-Path "$pgBin\psql.exe")) { throw ('PostgreSQL installation failed (exit code ' + $p.ExitCode + ')') }
    Remove-Item $exe -ErrorAction SilentlyContinue
  }
  Set-Service -Name 'sho3eb-pg' -StartupType Automatic -ErrorAction SilentlyContinue
  Start-Service -Name 'sho3eb-pg' -ErrorAction SilentlyContinue
  $env:PGPASSWORD = $cfg.pgPass
  $env:PGOPTIONS = '-c client_min_messages=warning'
  $ready = $false
  $ErrorActionPreference = 'Continue'
  for ($i = 0; $i -lt 30; $i++) { & "$pgBin\pg_isready.exe" -h 127.0.0.1 -p $PgPort 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { $ready = $true; break }; Start-Sleep 2 }
  $ErrorActionPreference = 'Stop'
  if (-not $ready) { throw 'PostgreSQL service is not responding' }
  Ok ('PostgreSQL running on port ' + $PgPort)

  function Psql($db, $sql) {
    $ErrorActionPreference = 'Continue'
    $out = & "$pgBin\psql.exe" -h 127.0.0.1 -p $PgPort -U postgres -d $db -v ON_ERROR_STOP=1 -q -t -A -c $sql 2>&1
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($exitCode -ne 0) { throw ('Database error: ' + ($out | Out-String)) }
    return (($out | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) | Out-String).Trim()
  }

  # ---------- 3. database + roles + schema ----------
  Step 3 'Creating database and tables'
  if ((Psql 'postgres' "select count(*) from pg_database where datname='sho3eb'") -eq '0') { Psql 'postgres' 'create database sho3eb' | Out-Null }
  Psql 'sho3eb' "do `$x`$ begin if not exists (select 1 from pg_roles where rolname='anon') then create role anon nologin; end if; if not exists (select 1 from pg_roles where rolname='authenticated') then create role authenticated nologin; end if; if not exists (select 1 from pg_roles where rolname='authenticator') then create role authenticator login noinherit; end if; end `$x`$;" | Out-Null
  Psql 'sho3eb' ("alter role authenticator with login password '" + $cfg.authPass + "'") | Out-Null
  Psql 'sho3eb' 'grant anon, authenticated to authenticator; grant usage on schema public to anon, authenticated;' | Out-Null
  $sqlFile = "$Root\server.sql"
  Invoke-WebRequest -Uri ($SqlUrl + '?v=' + [DateTime]::Now.Ticks) -OutFile $sqlFile -UseBasicParsing
  $ErrorActionPreference = 'Continue'
  $out = & "$pgBin\psql.exe" -h 127.0.0.1 -p $PgPort -U postgres -d sho3eb -v ON_ERROR_STOP=1 -q -f $sqlFile 2>&1
  $sqlExit = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($sqlExit -ne 0) { throw ('Schema error: ' + ($out | Out-String)) }
  Psql 'sho3eb' ("insert into erp_srv_cfg(k,v) values('code','" + $Code + "'),('secret','" + $Secret + "') on conflict(k) do update set v=excluded.v") | Out-Null
  Ok 'Database sho3eb is ready'

  # ---------- 4. PostgREST ----------
  Step 4 'API service (PostgREST)'
  Get-Process postgrest, cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  if (-not (Test-Path "$Root\bin\postgrest.exe")) {
    $u = $null
    try {
      $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/PostgREST/postgrest/releases/latest' -Headers @{ 'User-Agent' = 'sho3eb-setup' }
      $asset = $rel.assets | Where-Object { $_.name -match 'windows' -and $_.name -match '\.zip$' } | Select-Object -First 1
      if ($asset) { $u = $asset.browser_download_url }
    } catch {}
    if (-not $u) { $u = $PgrstFallback }
    $zip = "$env:TEMP\sho3eb-postgrest.zip"
    Invoke-WebRequest -Uri $u -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath "$Root\bin\pgrst" -Force
    $exe = Get-ChildItem "$Root\bin\pgrst" -Recurse -Filter postgrest.exe | Select-Object -First 1
    Copy-Item $exe.FullName "$Root\bin\postgrest.exe" -Force
    Remove-Item $zip -ErrorAction SilentlyContinue
  }
  @(
    ('db-uri = "postgres://authenticator:' + $cfg.authPass + '@127.0.0.1:' + $PgPort + '/sho3eb"'),
    'db-schemas = "public"',
    'db-anon-role = "anon"',
    'db-pool = 10',
    'server-host = "127.0.0.1"',
    ('server-port = ' + $ApiPort)
  ) | Set-Content -Path "$Root\postgrest.conf" -Encoding ASCII
  Ok 'PostgREST installed'

  # ---------- 5. Cloudflare tunnel ----------
  Step 5 'Secure internet link (Cloudflare tunnel)'
  if (-not (Test-Path "$Root\bin\cloudflared.exe")) {
    Invoke-WebRequest -Uri $CfUrl -OutFile "$Root\bin\cloudflared.exe" -UseBasicParsing
  }
  Ok 'cloudflared installed'

  # ---------- 6. runner (auto start + heartbeat + daily backup) ----------
  Step 6 'Auto-start service, self-healing, heartbeat and daily backup'
  $task = 'Sho3eb Server'
  try { Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue } catch {}
  Start-Sleep 2
  $newRunner = $false
  try {
    $dl = "$Root\runner-download.ps1"
    Invoke-WebRequest -Uri ($RunnerUrl + '?v=' + [DateTime]::Now.Ticks) -OutFile $dl -UseBasicParsing
    Start-Sleep 3
    if ((Test-Path $dl) -and ((Get-Content $dl -TotalCount 1) -match 'RUNNER_VERSION')) { Move-Item $dl "$Root\run.ps1" -Force; $newRunner = $true }
  } catch { Write-Host ('   Download problem: ' + $_) -ForegroundColor Yellow }
  if (-not $newRunner) {
    Write-Host ''
    Write-Host '   WARNING: the server runner file was removed right after download.' -ForegroundColor Yellow
    Write-Host '   This is usually the antivirus. It is a false alarm: the file only keeps' -ForegroundColor Yellow
    Write-Host '   PostgreSQL, the API and the Cloudflare link running and sends a heartbeat.' -ForegroundColor Yellow
    Write-Host '   Fix: in your antivirus restore the file from quarantine and add the folder' -ForegroundColor Yellow
    Write-Host '        C:\Sho3ebServer to the exclusions, then run this setup again.' -ForegroundColor Yellow
    if (-not (Test-Path "$Root\run.ps1")) { throw 'The server runner is missing (blocked by the antivirus). Add C:\Sho3ebServer to the antivirus exclusions and run the setup again.' }
    Write-Host '   For now the server will keep using the previous runner.' -ForegroundColor Yellow
  }
  Get-Process postgrest, cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Root + '\run.ps1"')
  # start with Windows + a watchdog every 5 minutes (a running copy keeps going; a stopped/updated runner comes back by itself)
  $t1 = New-ScheduledTaskTrigger -AtStartup
  $t2 = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
  $trg = @($t1, $t2)
  $pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName $task -Action $act -Trigger $trg -Principal $pr -Settings $set -Force | Out-Null
  Start-ScheduledTask -TaskName $task
  Ok 'Service registered (starts with Windows)'

  # ---------- 7. keep the computer awake on power ----------
  Step 7 'Power settings (no sleep while plugged in)'
  powercfg /change standby-timeout-ac 0 | Out-Null
  powercfg /change hibernate-timeout-ac 0 | Out-Null
  try { powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 0 | Out-Null; powercfg /setactive SCHEME_CURRENT | Out-Null } catch {}
  Ok 'Sleep disabled on AC power (closing the lid will not stop the server)'

  # ---------- 8. verify ----------
  Step 8 'Checking the server'
  $api = $false
  for ($i = 0; $i -lt 30; $i++) {
    try {
      $r = Invoke-RestMethod -Method Post -Uri ('http://127.0.0.1:' + $ApiPort + '/rpc/erp_srv_info') -ContentType 'application/json' -Body (@{ _secret = $Secret } | ConvertTo-Json)
      if ($r.code -eq $Code) { $api = $true; break }
    } catch {}
    Start-Sleep 3
  }
  if (-not $api) { throw ('API is not answering. See ' + $Root + '\logs\api.err.log') }
  Ok 'API answers locally'
  $url = ''
  for ($i = 0; $i -lt 30; $i++) { if (Test-Path "$Root\current-url.txt") { $url = (Get-Content "$Root\current-url.txt" -Raw).Trim() }; if ($url) { break }; Start-Sleep 3 }
  if ($url) { Ok ('Internet link: ' + $url) } else { Write-Host '   The internet link is still starting - it will appear in the admin panel within 2 minutes.' -ForegroundColor Yellow }

  Write-Host ''
  Write-Host '==============================================' -ForegroundColor Green
  Write-Host ' DONE. Server ' $Code ' is installed and running.' -ForegroundColor Green
  Write-Host ' Go back to the admin panel: it will show "online" with the specs.' -ForegroundColor Green
  Write-Host ' Files: C:\Sho3ebServer   Backups: C:\Sho3ebServer\backups' -ForegroundColor Green
  Write-Host ' Keep this computer ON and connected to the internet.' -ForegroundColor Green
  Write-Host '==============================================' -ForegroundColor Green
}
catch {
  Write-Host ''
  Write-Host ('SETUP FAILED: ' + $_) -ForegroundColor Red
  Write-Host 'Take a photo of this window and send it for support. You can run the setup file again after fixing.' -ForegroundColor Red
}
