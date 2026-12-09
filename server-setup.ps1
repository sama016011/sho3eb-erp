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
  New-Item -ItemType Directory -Force -Path $Root, "$Root\bin", "$Root\backups", "$Root\logs" | Out-Null
  $cfgFile = "$Root\config.json"
  $cfg = $null
  if (Test-Path $cfgFile) { try { $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json } catch { $cfg = $null } }
  if (-not $cfg) { $cfg = [pscustomobject]@{ pgPass = (RandPw); authPass = (RandPw) } }
  foreach ($kv in @(@('code',$Code),@('secret',$Secret),@('main',$MainUrl),@('mainKey',$MainKey),@('pgPort',$PgPort),@('apiPort',$ApiPort))) {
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
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw ('Database error: ' + ($out | Out-String)) }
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
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($code -ne 0) { throw ('Schema error: ' + ($out | Out-String)) }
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
  Step 6 'Auto-start service, heartbeat and daily backup'
  $runner = @'
$ErrorActionPreference = 'Continue'
$Root = 'C:\Sho3ebServer'
$cfg = Get-Content "$Root\config.json" -Raw | ConvertFrom-Json
$env:PATH = "$Root\pgsql\bin;$env:PATH"
$env:PGPASSWORD = $cfg.pgPass
$env:PGOPTIONS = '-c client_min_messages=warning'
$tlog = "$Root\logs\tunnel.log"
$lastBackup = ''
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
function Log($t) { Add-Content -Path "$Root\logs\run.log" -Value ((Get-Date).ToString('s') + ' ' + $t) }
function Beat($url) {
  $os = Get-CimInstance Win32_OperatingSystem
  $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
  $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
  $db = & "$Root\pgsql\bin\psql.exe" -h 127.0.0.1 -p $cfg.pgPort -U postgres -d sho3eb -t -A -c "select pg_database_size('sho3eb')" 2>$null
  $dbn = 0; [double]::TryParse(("" + $db).Trim(), [ref]$dbn) | Out-Null
  $specs = @{
    host = $env:COMPUTERNAME; os = $os.Caption; cpu = ("" + $cpu.Name).Trim(); cores = $cpu.NumberOfLogicalProcessors
    ram_gb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1); ram_free_gb = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
    disk_total_gb = [math]::Round($disk.Size / 1GB, 1); disk_free_gb = [math]::Round($disk.FreeSpace / 1GB, 1)
    db_mb = [math]::Round($dbn / 1MB, 1); boot = $os.LastBootUpTime.ToString('s'); api = (Get-Process postgrest -ErrorAction SilentlyContinue) -ne $null; api_port = $cfg.apiPort
  }
  $body = @{ _code = $cfg.code; _secret = $cfg.secret; _url = $url; _specs = $specs } | ConvertTo-Json -Depth 4 -Compress
  Invoke-RestMethod -Method Post -Uri ($cfg.main + '/rest/v1/rpc/erp_server_beat') -Headers @{ apikey = $cfg.mainKey; Authorization = ('Bearer ' + $cfg.mainKey) } -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body)) | Out-Null
}
function Backup {
  $d = (Get-Date).ToString('yyyy-MM-dd')
  & "$Root\pgsql\bin\pg_dump.exe" -h 127.0.0.1 -p $cfg.pgPort -U postgres -Fc -f "$Root\backups\sho3eb-$d.dump" sho3eb 2>$null
  Get-ChildItem "$Root\backups\*.dump" | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-14) } | Remove-Item -ErrorAction SilentlyContinue
  Log ('backup ' + $d)
}
Log 'runner started'
while ($true) {
  try {
    Start-Service -Name 'sho3eb-pg' -ErrorAction SilentlyContinue
    if (-not (Get-Process postgrest -ErrorAction SilentlyContinue)) {
      Start-Process -FilePath "$Root\bin\postgrest.exe" -ArgumentList ('"' + $Root + '\postgrest.conf"') -NoNewWindow -RedirectStandardOutput "$Root\logs\api.out.log" -RedirectStandardError "$Root\logs\api.err.log"
      Log 'postgrest started'; Start-Sleep 3
    }
    if (-not (Get-Process cloudflared -ErrorAction SilentlyContinue)) {
      Remove-Item $tlog -ErrorAction SilentlyContinue
      Start-Process -FilePath "$Root\bin\cloudflared.exe" -ArgumentList @('tunnel', '--no-autoupdate', '--url', ('http://127.0.0.1:' + $cfg.apiPort), '--logfile', ('"' + $tlog + '"')) -WindowStyle Hidden
      Log 'tunnel started'; Start-Sleep 10
    }
    $url = ''
    if (Test-Path $tlog) { $m = Select-String -Path $tlog -Pattern 'https://[a-z0-9-]+\.trycloudflare\.com' | Select-Object -Last 1; if ($m) { $url = $m.Matches[0].Value } }
    Set-Content -Path "$Root\current-url.txt" -Value $url
    Beat $url
    $d = (Get-Date).ToString('yyyy-MM-dd')
    if ($d -ne $lastBackup -and ((Get-Date).Hour -ge 2 -or -not (Test-Path "$Root\backups\sho3eb-$d.dump"))) { Backup; $lastBackup = $d }
  } catch { Log ("error: " + $_) }
  Start-Sleep 60
}
'@
  Set-Content -Path "$Root\run.ps1" -Value $runner -Encoding ASCII
  $task = 'Sho3eb Server'
  try { Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue } catch {}
  Get-Process postgrest, cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Root + '\run.ps1"')
  $trg = New-ScheduledTaskTrigger -AtStartup
  $pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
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
