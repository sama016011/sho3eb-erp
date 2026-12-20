#!/usr/bin/env bash
# ============================================================
# Sho3eb ERP - local server setup for Linux (Ubuntu / Debian, x64 or arm64)
# Usage (automatic pairing):  wget -qO- https://<site>/i | sudo bash      (or: curl -fsSL https://<site>/i | sudo bash)
#    or the file downloaded from the admin panel:  sudo bash Sho3eb-Server-Setup-S<n>.sh
#    or with a short setup code:  ... | sudo bash -s <SETUP-CODE>
# Installs: PostgreSQL (service) + PostgREST (API) + Cloudflare tunnel (HTTPS link) + self-healing runner.
# Everything starts automatically with the machine. Safe to run again (repair / update).
# ============================================================
set -Eeuo pipefail
MAIN_URL='https://ggkofxjfiijbdhqgelog.supabase.co'
MAIN_KEY='sb_publishable_IPH9d0mbj7fzAG9bj6eXCA_JPpzVbKH'
SITE='https://sama016011.github.io/sho3eb-erp/'
ROOT=/opt/sho3eb
APIPORT=3000
PGRST_FALLBACK='https://github.com/PostgREST/postgrest/releases/download/v12.2.3/postgrest-v12.2.3-linux-static-x64.tar.xz'
TOKEN="${1:-${SHO3EB_CODE:-}}"
# filled in when the file is downloaded from the admin panel (then no setup code is needed)
PRESET_CODE='{{CODE}}'
PRESET_SECRET='{{SECRET}}'

G='\033[1;32m'; Y='\033[1;33m'; R='\033[1;31m'; C='\033[1;36m'; N='\033[0m'
# installation progress is reported to the main server (visible to the admin) when a setup code is used
slog() { [ -n "${TOKEN:-}" ] || return 0; local m; m=$(printf '%s' "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g' | cut -c1-900); curl -s -m 15 -X POST "$MAIN_URL/rest/v1/rpc/erp_setup_log" -H "apikey: $MAIN_KEY" -H "Authorization: Bearer $MAIN_KEY" -H 'Content-Type: application/json' -d "{\"_tok\":\"$TOKEN\",\"_msg\":\"$m\"}" >/dev/null 2>&1 || true; }
step() { echo; echo -e "${C}[$1/8] $2${N}"; slog "[$1/8] $2"; }
ok() { echo -e "   ${G}OK${N}  $1"; }
fail() { slog "FAILED: $*"; echo; echo -e "${R}SETUP FAILED: $*${N}"; echo -e "${Y}Take a photo of this screen and send it for support. You can run the same command again after fixing.${N}"; exit 1; }
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR

echo -e "${Y}============================================${N}"
echo -e "${Y} Sho3eb ERP Server Setup (Linux)${N}"
echo -e "${Y}============================================${N}"
[ "$(id -u)" -eq 0 ] || fail "run it with sudo:  sudo bash $0  (or: curl -fsSL ${SITE}linux.sh | sudo bash -s CODE)"
MODE=pair; if [[ "$PRESET_CODE" =~ ^S[0-9]+$ ]]; then MODE=preset; elif [ -n "$TOKEN" ]; then MODE=token; fi
command -v apt-get >/dev/null || fail 'this setup supports Ubuntu / Debian (apt).'

# ---------- 1. tools + setup code ----------
step 1 'Preparing tools and reading the setup code'
export DEBIAN_FRONTEND=noninteractive
# a fresh cloud machine runs automatic updates on first boot: wait for the package lock instead of failing
systemctl stop unattended-upgrades apt-daily.service apt-daily-upgrade.service >/dev/null 2>&1 || true
AP='-o DPkg::Lock::Timeout=1800 -o Acquire::Retries=5'
apt-get $AP update -qq >/dev/null
apt-get $AP install -y -qq curl ca-certificates jq xz-utils postgresql >/dev/null
rpc() { curl -s -m 30 -X POST "$MAIN_URL/rest/v1/rpc/$1" -H "apikey: $MAIN_KEY" -H "Authorization: Bearer $MAIN_KEY" -H 'Content-Type: application/json' -d "$2"; }
if [ "$MODE" = preset ]; then CODE="$PRESET_CODE"; SECRET="$PRESET_SECRET"
elif [ "$MODE" = pair ]; then
  # automatic pairing: show a number here, the admin approves it in the admin panel
  OSN=$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}")
  REQ=$(rpc erp_pair_request "$(jq -nc --arg h "$(hostname)" --arg o "$OSN" '{_host:$h,_os:$o}')")
  PID=$(echo "$REQ" | jq -r '.id // empty' 2>/dev/null || true); PKEY=$(echo "$REQ" | jq -r '.key // empty' 2>/dev/null || true); PAIR=$(echo "$REQ" | jq -r '.pair // empty' 2>/dev/null || true)
  [ -n "$PID" ] && [ -n "$PAIR" ] || fail "could not reach the main server - check the internet connection. ($REQ)"
  echo
  echo -e "${Y}   ┌──────────────────────────────────────────────┐${N}"
  echo -e "${Y}   │  Pairing number:   ${G}${PAIR:0:3} ${PAIR:3:3}${Y}                    │${N}"
  echo -e "${Y}   └──────────────────────────────────────────────┘${N}"
  echo -e "   In the admin panel: Servers -> \"Add Linux server\" -> type this number and press Approve."
  echo -e "   (valid for 30 minutes - waiting...)"
  CODE=''; SECRET=''
  for _ in $(seq 1 450); do
    sleep 4
    POLL=$(rpc erp_pair_poll "$(jq -nc --arg i "$PID" --arg k "$PKEY" '{_id:$i,_key:$k}')")
    ST=$(echo "$POLL" | jq -r '.status // empty' 2>/dev/null || true)
    case "$ST" in
      approved) CODE=$(echo "$POLL" | jq -r '.code'); SECRET=$(echo "$POLL" | jq -r '.secret'); break ;;
      rejected) fail 'the admin rejected this server.' ;;
      expired) fail 'the pairing number expired. Run the same command again to get a new number.' ;;
    esac
  done
  [ -n "$CODE" ] || fail 'not approved within 30 minutes. Run the same command again.'
  echo -e "   ${G}Approved by the admin panel.${N}"
else
CLAIM=$(curl -s -m 30 -X POST "$MAIN_URL/rest/v1/rpc/erp_setup_claim" -H "apikey: $MAIN_KEY" -H "Authorization: Bearer $MAIN_KEY" -H 'Content-Type: application/json' -d "{\"_tok\":\"$TOKEN\"}")
CODE=$(echo "$CLAIM" | jq -r '.code // empty' 2>/dev/null || true); SECRET=$(echo "$CLAIM" | jq -r '.secret // empty' 2>/dev/null || true)
[ -n "$CODE" ] && [ -n "$SECRET" ] || fail "the setup code $TOKEN is wrong or expired (valid 3 hours). Create a new one from the admin panel. ($CLAIM)"
fi
[[ "$CODE" =~ ^S[0-9]+$ ]] || fail "invalid server code: $CODE"
mkdir -p "$ROOT/bin" "$ROOT/logs" "$ROOT/backups"
OLD="$ROOT/config.json"; AUTHPASS=''
[ -f "$OLD" ] && AUTHPASS=$(jq -r '.authPass // empty' "$OLD" 2>/dev/null || true)
[ -n "$AUTHPASS" ] || AUTHPASS=$(od -An -N64 -tx1 /dev/urandom | tr -dc 'a-f0-9' | cut -c1-32)
ok "server $CODE"

# ---------- 2. PostgreSQL ----------
step 2 'PostgreSQL database'
systemctl enable --now postgresql >/dev/null 2>&1 || true
PGVER=$(ls /etc/postgresql 2>/dev/null | sort -V | tail -n 1 || true); [ -n "$PGVER" ] || PGVER=$(ls /usr/lib/postgresql 2>/dev/null | sort -V | tail -n 1 || true)
[ -n "$PGVER" ] || fail "PostgreSQL is not installed (apt-get install postgresql failed)"
[ -d "/etc/postgresql/$PGVER/main" ] || pg_createcluster "$PGVER" main --start >/dev/null 2>&1 || true
PGPORT=$(sed -nE 's/^[[:space:]]*port[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "/etc/postgresql/$PGVER/main/postgresql.conf" 2>/dev/null | tail -n 1 || true); [[ "$PGPORT" =~ ^[0-9]+$ ]] || PGPORT=5432
pgup() { runuser -u postgres -- pg_isready -p "$PGPORT" -q >/dev/null 2>&1; }
for t in $(seq 1 150); do
  pgup && break
  # small cloud machines are slow on first boot: make sure the cluster exists and is started
  if [ "$t" = 10 ] || [ "$t" = 60 ] || [ "$t" = 110 ]; then
    [ -d "/etc/postgresql/$PGVER/main" ] || pg_createcluster "$PGVER" main >/dev/null 2>&1 || true
    pg_ctlcluster "$PGVER" main start >/dev/null 2>&1 || systemctl restart "postgresql@$PGVER-main" >/dev/null 2>&1 || true
    slog "waiting for PostgreSQL ($t s)"
  fi
  sleep 1
done
pgup || fail "PostgreSQL did not start: $(pg_lsclusters 2>&1 | tail -n 2 | tr '\n' ' ') $(tail -n 4 /var/log/postgresql/postgresql-$PGVER-main.log 2>/dev/null | tr '\n' ' ')"
ok "PostgreSQL $PGVER running on port $PGPORT"

# ---------- 3. database + tables ----------
step 3 'Creating database and tables'
P() { runuser -u postgres -- psql -p "$PGPORT" -v ON_ERROR_STOP=1 -tAq "$@"; }
[ "$(P -d postgres -c "select 1 from pg_database where datname='sho3eb'")" = 1 ] || P -d postgres -c 'create database sho3eb' >/dev/null
P -d sho3eb -c "do \$x\$ begin if not exists (select 1 from pg_roles where rolname='anon') then create role anon nologin; end if; if not exists (select 1 from pg_roles where rolname='authenticated') then create role authenticated nologin; end if; if not exists (select 1 from pg_roles where rolname='authenticator') then create role authenticator login noinherit; end if; end \$x\$;" >/dev/null
P -d sho3eb -c "alter role authenticator with login password '$AUTHPASS'" >/dev/null
P -d sho3eb -c 'grant anon, authenticated to authenticator; grant usage on schema public to anon, authenticated;' >/dev/null
curl -fsSL -m 120 "${SITE}server.sql?v=$(date +%s)" -o "$ROOT/server.sql"; chmod 644 "$ROOT/server.sql"
P -d sho3eb -f "$ROOT/server.sql" >/dev/null 2>"$ROOT/logs/schema.err" || fail "schema error: $(tail -n 3 "$ROOT/logs/schema.err")"
P -d sho3eb -c "insert into erp_srv_cfg(k,v) values('code','$CODE'),('secret','$SECRET') on conflict(k) do update set v=excluded.v" >/dev/null
ok 'Database sho3eb is ready'

# ---------- 4. PostgREST ----------
step 4 'API service (PostgREST)'
ARCH=$(uname -m)
if [ ! -x "$ROOT/bin/postgrest" ]; then
  want='linux-static-x86-64'; [ "$ARCH" = aarch64 ] && want='linux-static-aarch64'
  U=$(curl -s -m 30 -H 'User-Agent: sho3eb-setup' https://api.github.com/repos/PostgREST/postgrest/releases/latest | jq -r --arg w "$want" '.assets[]?.browser_download_url | select(contains($w))' 2>/dev/null | head -n 1 || true)
  [ -n "$U" ] || { U="$PGRST_FALLBACK"; [ "$ARCH" = aarch64 ] && U='https://github.com/PostgREST/postgrest/releases/download/v16.8/postgrest-v16.8-linux-static-aarch64.tar.xz'; }
  curl -fsSL -m 300 "$U" -o /tmp/pgrst.tar.xz
  tar -xJf /tmp/pgrst.tar.xz -C "$ROOT/bin"; rm -f /tmp/pgrst.tar.xz; chmod 755 "$ROOT/bin/postgrest"
fi
cat > "$ROOT/postgrest.conf" <<EOF
db-uri = "postgres://authenticator:$AUTHPASS@127.0.0.1:$PGPORT/sho3eb"
db-schemas = "public"
db-anon-role = "anon"
db-pool = 10
server-host = "127.0.0.1"
server-port = $APIPORT
EOF
chmod 600 "$ROOT/postgrest.conf"
ok "PostgREST $("$ROOT/bin/postgrest" --version 2>/dev/null | head -n 1 || echo installed)"

# ---------- 5. Cloudflare tunnel ----------
step 5 'Secure internet link (Cloudflare tunnel)'
if [ ! -x "$ROOT/bin/cloudflared" ]; then
  cf='cloudflared-linux-amd64'; [ "$ARCH" = aarch64 ] && cf='cloudflared-linux-arm64'
  curl -fsSL -m 300 "https://github.com/cloudflare/cloudflared/releases/latest/download/$cf" -o "$ROOT/bin/cloudflared"; chmod 755 "$ROOT/bin/cloudflared"
fi
ok 'cloudflared installed'

# ---------- 6. config + services ----------
step 6 'Auto-start services, self-healing, heartbeat and daily backup'
jq -n --arg code "$CODE" --arg secret "$SECRET" --arg main "$MAIN_URL" --arg key "$MAIN_KEY" --argjson pg "$PGPORT" --argjson api "$APIPORT" \
  --arg sql "${SITE}server.sql" --arg run "${SITE}server-runner.sh" --arg ap "$AUTHPASS" \
  '{code:$code,secret:$secret,main:$main,mainKey:$key,pgPort:$pg,apiPort:$api,sqlUrl:$sql,runnerUrl:$run,authPass:$ap,platform:"linux"}' > "$ROOT/config.json"
chmod 600 "$ROOT/config.json"
curl -fsSL -m 60 "${SITE}server-runner.sh?v=$(date +%s)" -o "$ROOT/runner.new.sh"
grep -m1 -c 'RUNNER_VERSION' "$ROOT/runner.new.sh" >/dev/null && bash -n "$ROOT/runner.new.sh" || fail 'could not download the server runner (server-runner.sh)'
mv -f "$ROOT/runner.new.sh" "$ROOT/runner.sh"; chmod 755 "$ROOT/runner.sh"
cat > /etc/systemd/system/sho3eb-api.service <<EOF
[Unit]
Description=Sho3eb ERP API (PostgREST)
After=network-online.target postgresql.service
Wants=network-online.target
[Service]
ExecStart=$ROOT/bin/postgrest $ROOT/postgrest.conf
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/sho3eb-tunnel.service <<EOF
[Unit]
Description=Sho3eb ERP internet link (Cloudflare quick tunnel)
After=network-online.target sho3eb-api.service
Wants=network-online.target
[Service]
ExecStart=$ROOT/bin/cloudflared tunnel --no-autoupdate --protocol http2 --url http://127.0.0.1:$APIPORT --logfile $ROOT/logs/tunnel.log
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/sho3eb-runner.service <<EOF
[Unit]
Description=Sho3eb ERP server runner (self-healing, heartbeat, backup, remote maintenance)
After=network-online.target sho3eb-api.service
Wants=network-online.target
[Service]
ExecStart=/bin/bash $ROOT/runner.sh
Restart=always
RestartSec=20
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable sho3eb-api sho3eb-tunnel sho3eb-runner >/dev/null 2>&1
systemctl restart sho3eb-api; sleep 3
rm -f "$ROOT/logs/tunnel.log"; systemctl restart sho3eb-tunnel
systemctl restart sho3eb-runner
ok 'Services registered (start with the machine)'

# ---------- 7. keep running ----------
step 7 'Power settings (no sleep)'
systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null 2>&1 || true
if [ -f /etc/systemd/logind.conf ]; then
  sed -i -E 's/^#?HandleLidSwitch=.*/HandleLidSwitch=ignore/; s/^#?HandleLidSwitchExternalPower=.*/HandleLidSwitchExternalPower=ignore/' /etc/systemd/logind.conf
  grep -q '^HandleLidSwitch=' /etc/systemd/logind.conf || echo 'HandleLidSwitch=ignore' >> /etc/systemd/logind.conf
fi
ok 'Sleep disabled (closing a laptop lid will not stop the server)'

# ---------- 8. verify ----------
step 8 'Checking the server'
API_OK=false
for _ in $(seq 1 30); do h=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "http://127.0.0.1:$APIPORT/" || true); if [ "${h:-000}" -ge 200 ] 2>/dev/null && [ "$h" -lt 500 ]; then API_OK=true; break; fi; sleep 2; done
[ "$API_OK" = true ] || fail "the API did not start: $(journalctl -u sho3eb-api -n 5 --no-pager | tail -n 3)"
ok 'API answers locally'
URL=''
for _ in $(seq 1 40); do URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$ROOT/logs/tunnel.log" 2>/dev/null | tail -n 1 || true); [ -n "$URL" ] && break; sleep 3; done
[ -n "$URL" ] && ok "Internet link: $URL" || echo -e "   ${Y}The internet link is still starting - the runner will finish it automatically.${N}"
trap - ERR
echo
echo -e "${G}============================================${N}"
slog "DONE: server $CODE installed ${URL:-}"
echo -e "${G} DONE. Server $CODE is installed and running.${N}"
echo -e "${G} It appears as connected in the admin panel within 1-2 minutes.${N}"
echo -e "${G}============================================${N}"
