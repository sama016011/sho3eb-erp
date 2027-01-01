#!/usr/bin/env bash
# RUNNER_VERSION: 13
# ============================================================
# Sho3eb ERP - Linux server runner (keeps the local server healthy)
# - PostgreSQL, PostgREST API and the Cloudflare tunnel are checked every 30 seconds
# - A dead public link ("Tunnel not found") is replaced automatically
# - Heartbeat every minute with health + specs; remote maintenance commands from the admin panel
# - Hourly config check (server code/secret), daily backup (14 days), daily self-update
# - Cloud VMs (Oracle Always Free): useful periodic work keeps the VM above the idle-reclaim threshold
#   (database maintenance, backup compression + restore verification, and a low-priority CPU burst)
# - v8: permanent HTTPS link https://<public-ip>.sslip.io (Caddy + free Let's Encrypt certificate) when ports 80/443 are open;
#   the Cloudflare quick tunnel stays as an automatic fallback
# - v10: optional WhatsApp Web gateway for trials (wa_install): Node 20 + Baileys as service sho3eb-wa on 127.0.0.1:3100,
#   published by Caddy at https://<domain>/wa (linked-device QR login, per-company session tokens)
# Runs as the systemd service "sho3eb-runner" (systemd restarts it if it stops).
# ============================================================
RUNNER_VER=13
ROOT=/opt/sho3eb
CFG="$ROOT/config.json"
LOGF="$ROOT/logs/runner.log"
TLOG="$ROOT/logs/tunnel.log"
mkdir -p "$ROOT/logs" "$ROOT/backups"

c() { jq -r ".$1 // empty" "$CFG"; }
CODE=$(c code); SECRET=$(c secret); MAIN=$(c main); MKEY=$(c mainKey)
PGPORT=$(c pgPort); APIPORT=$(c apiPort); SQLURL=$(c sqlUrl); RUNNERURL=$(c runnerUrl)
API="http://127.0.0.1:${APIPORT:-3000}"

HEALS=0; LAST_HEAL=''; LAST_ERR=''; API_ERR=''; TUN_ERR=''
PG_OK=false; API_OK=false; TUN_OK=false; URL=''
PG_FAIL=0; API_FAIL=0; TUN_FAIL=0; TUN_RESTARTS=0
TUN_START=0; LAST_TUN_RESTART=0; LAST_BEAT=0; LAST_CFG=0; LAST_UPD=$(date +%s); LAST_BACKUP_DAY=''; MY_CODE=''
STARTED=$(date -Iseconds)
ST_OK=false; ST_DOM=''; ST_ERR=''; LAST_ST=0; ST_RUNS=0
LAST_KA=0; KA_RUNS=0; LAST_VERIFY=''; LAST_VERIFY_DAY=''; KA_ON=false
is_oracle() { grep -qi 'oraclecloud' /sys/class/dmi/id/chassis_asset_tag 2>/dev/null || [ "$(c keepAlive)" = true ]; }
is_oracle && [ "$(c keepAlive)" != false ] && KA_ON=true
declare -a RECENT=()

now() { date +%s; }
log() {
  local line; line="$(date -Iseconds) $*"
  RECENT+=("$line"); [ ${#RECENT[@]} -gt 80 ] && RECENT=("${RECENT[@]:1}")
  if [ -f "$LOGF" ] && [ "$(stat -c %s "$LOGF")" -gt 2097152 ]; then mv -f "$LOGF" "$LOGF.1"; fi
  echo "$line" >> "$LOGF"
}
heal() { HEALS=$((HEALS+1)); LAST_HEAL="$(date -Iseconds) $*"; }
q() { runuser -u postgres -- psql -p "$PGPORT" -d sho3eb -tAq -c "$1" 2>/dev/null; }
main_rpc() { curl -s -m 25 -X POST "$MAIN/rest/v1/rpc/$1" -H "apikey: $MKEY" -H "Authorization: Bearer $MKEY" -H 'Content-Type: application/json; charset=utf-8' --data-binary "$2"; }
http_code() { curl -s -o /dev/null -w '%{http_code}' -m 20 -H 'Accept: application/openapi+json' "$1/" 2>/dev/null; }
# any answer below 500 means PostgREST answered (through the tunnel too); 5xx/000 = down
api_ok() { local h; h=$(http_code "$1"); h=${h:-000}; if [ "$h" -ge 200 ] 2>/dev/null && [ "$h" -lt 500 ]; then return 0; fi; printf -v "$2" '%s' "HTTP $h"; return 1; }
pg_ok() { runuser -u postgres -- pg_isready -p "$PGPORT" -q; }
net_ok() { local h; h=$(curl -s -o /dev/null -w '%{http_code}' -m 12 -H "apikey: $MKEY" "$MAIN/rest/v1/"); [ "${h:-000}" != "000" ]; }
tun_url() { grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$TLOG" 2>/dev/null | tail -1; }
tun_dead() { tail -n 12 "$TLOG" 2>/dev/null | grep -qE 'Tunnel not found|Unauthorized|failed to request quick Tunnel|Too Many Requests|error="context canceled"'; }
tail_f() { [ -f "$1" ] && tail -n "$2" "$1" 2>/dev/null; }

start_db() { log 'db: restarting service'; systemctl restart postgresql; sleep 6; }
start_api() { systemctl restart sho3eb-api; log 'api: (re)started'; sleep 4; }
start_tunnel() {
  systemctl stop sho3eb-tunnel; sleep 2
  [ -f "$TLOG" ] && mv -f "$TLOG" "$TLOG.old"
  systemctl start sho3eb-tunnel
  TUN_START=$(now); LAST_TUN_RESTART=$(now); TUN_RESTARTS=$((TUN_RESTARTS+1)); URL=''; TUN_FAIL=0
  log "tunnel: (re)started - $1"
  for _ in $(seq 1 25); do sleep 3; URL=$(tun_url); [ -n "$URL" ] && break; done
  if [ -n "$URL" ]; then sleep 6; if api_ok "$URL" TUN_ERR; then TUN_OK=true; else TUN_OK=false; fi; log "tunnel: new link $URL ok=$TUN_OK"; fi
}

fix_config() {
  local res='' want="$CODE" cur cursec stuck
  if ! [[ "$want" =~ ^S[0-9]+$ ]]; then echo "config.json has an invalid code: $want"; return; fi
  cur=$(q "select coalesce((select v from erp_srv_cfg where k='code'),'')")
  cursec=$(q "select coalesce((select v from erp_srv_cfg where k='secret'),'')")
  if [ "$cur" != "$want" ]; then q "insert into erp_srv_cfg(k,v) values('code','$want') on conflict(k) do update set v=excluded.v" >/dev/null; res+="server code fixed: $cur -> $want"$'\n'; log "config: server code fixed $cur -> $want"; heal 'server code fixed'; fi
  if [ "$cursec" != "$SECRET" ]; then q "insert into erp_srv_cfg(k,v) values('secret','${SECRET//\'/\'\'}') on conflict(k) do update set v=excluded.v" >/dev/null; res+='server secret fixed'$'\n'; log 'config: server secret fixed'; heal 'server secret fixed'; fi
  MY_CODE=$(q "select coalesce((select v from erp_srv_cfg where k='code'),'')")
  stuck=$(q "select count(*) from erp_companies where server_code='MOVING'")
  [ -z "$res" ] && res="server code and secret are correct ($MY_CODE)"$'\n'
  res+="companies stuck in MOVING: $stuck"$'\n'
  res+="companies: $(q "select string_agg(name || ' [' || coalesce(server_code,'-') || '] ' || (select count(*) from erp_docs d where d.company_id=c.id), ' | ') from erp_companies c")"
  echo "$res"
}
backup() {
  local f; f="$ROOT/backups/sho3eb-$(date +%Y-%m-%d_%H%M).dump"
  runuser -u postgres -- pg_dump -p "$PGPORT" -Fc sho3eb > "$f" 2>/dev/null
  find "$ROOT/backups" -name '*.dump' -mtime +14 -delete 2>/dev/null
  log "backup $f"
  if [ -s "$f" ]; then jq -nc --arg file "$(basename "$f")" --argjson mb "$(du -m "$f" | cut -f1)" '{file:$file,mb:$mb}'; else rm -f "$f"; echo '"backup failed"'; fi
}
update_db() {
  local f="$ROOT/server.sql" out
  curl -fsSL -m 120 "$SQLURL?v=$(now)" -o "$f" || { echo '"download failed"'; return 1; }
  chmod 644 "$f"
  out=$(runuser -u postgres -- psql -p "$PGPORT" -d sho3eb -v ON_ERROR_STOP=1 -q -f "$f" 2>&1); local rc=$?
  q "notify pgrst, 'reload schema'" >/dev/null
  if [ $rc -ne 0 ]; then jq -nc --arg e "$(echo "$out" | tail -n 3)" '"schema error: "+$e'; return 1; fi
  log 'db: schema updated'
  # every server gets the WhatsApp gateway automatically (new servers, and old installs without the outbox secret)
  if [ ! -f /etc/systemd/system/sho3eb-wa.service ] || [ ! -s "$WA_DIR/gw.secret" ]; then ( wa_install >>"$ROOT/wa-install.log" 2>&1 & ) ; fi
  echo '"schema updated"'
}
self_update() { # $1=force
  local tmp="$ROOT/runner.new.sh" v
  curl -fsSL -m 60 "$RUNNERURL?v=$(now)" -o "$tmp" || { echo 'download failed'; return 1; }
  v=$(head -n 3 "$tmp" | grep -oE 'RUNNER_VERSION: *[0-9]+' | grep -oE '[0-9]+$')
  if [ -z "$v" ]; then rm -f "$tmp"; echo 'invalid runner file'; return 1; fi
  if [ "$1" != force ] && [ "$v" -le "$RUNNER_VER" ]; then rm -f "$tmp"; echo "already latest v$RUNNER_VER"; return 0; fi
  bash -n "$tmp" || { rm -f "$tmp"; echo 'runner file has syntax errors'; return 1; }
  chmod 755 "$tmp"; mv -f "$tmp" "$ROOT/runner.sh"
  log "runner: updated to v$v, systemd restarts it"; echo "updated to v$v"
}
# ---- Oracle idle-reclaim protection: Always Free VMs are reclaimed when, over 7 days, the CPU 95th percentile
# ---- (and network, and memory on A1) stay below 20%. Every 10 minutes we run ~80s of real maintenance work,
# ---- then top it up with a nice-19 burst so the 95th percentile stays above 20% without slowing the ERP.
keepalive() {
  local t0 t; t0=$(now); KA_RUNS=$((KA_RUNS+1))
  q 'VACUUM (ANALYZE) erp_docs' >/dev/null
  local f; f=$(ls -1t "$ROOT"/backups/*.dump 2>/dev/null | sed -n '2p')  # keep the newest dump uncompressed, compress one older dump per run
  [ -n "$f" ] && nice -n 19 xz -T1 -6 "$f" 2>/dev/null
  find "$ROOT/backups" -name '*.dump.xz' -mtime +30 -delete 2>/dev/null
  t=$(( 80 - ($(now) - t0) )); [ $t -gt 5 ] && timeout "$t" nice -n 19 sha256sum /dev/zero >/dev/null 2>&1
  LAST_KA=$(now)
}
verify_backup() { # restore the newest backup into a scratch database and count records (proves backups are usable)
  local f n db=sho3eb_verify
  f=$(ls -1t "$ROOT"/backups/*.dump 2>/dev/null | head -n 1); [ -z "$f" ] && { LAST_VERIFY="$(date -Iseconds) no backup"; return; }
  runuser -u postgres -- dropdb -p "$PGPORT" --if-exists $db 2>/dev/null; runuser -u postgres -- createdb -p "$PGPORT" $db 2>/dev/null
  nice -n 19 runuser -u postgres -- pg_restore -p "$PGPORT" -d $db --no-owner "$f" >/dev/null 2>&1
  n=$(runuser -u postgres -- psql -p "$PGPORT" -d $db -tAq -c 'select count(*) from erp_docs' 2>/dev/null)
  runuser -u postgres -- dropdb -p "$PGPORT" --if-exists $db 2>/dev/null
  LAST_VERIFY="$(date -Iseconds | cut -c1-16) $(basename "$f"): ${n:-FAILED} records"; log "verify: $LAST_VERIFY"
}

status_json() { jq -nc --argjson pg "$PG_OK" --argjson api "$API_OK" --argjson tun "$TUN_OK" --arg url "$URL" --argjson heals "$HEALS" --arg lh "$LAST_HEAL" --argjson tr "$TUN_RESTARTS" '{pg_ok:$pg,api_ok:$api,tunnel_ok:$tun,url:$url,heals:$heals,last_heal:$lh,tunnel_restarts:$tr}'; }

# ---- v10: WhatsApp Web gateway (trial, no official API). Installed on demand by the "wa_install" command.
WA_DIR="$ROOT/wa"
wa_node() { if [ -x "$ROOT/node/bin/node" ] && [ "$("$ROOT/node/bin/node" -v | cut -c2- | cut -d. -f1)" -ge 22 ] 2>/dev/null; then echo "$ROOT/node/bin"; return 0; fi
  if command -v node >/dev/null 2>&1 && [ "$(node -v | cut -c2- | cut -d. -f1)" -ge 22 ] 2>/dev/null; then dirname "$(command -v node)"; return 0; fi; return 1; }
wa_install() {
  local a v=v22.19.0 base nb h i
  mkdir -p "$WA_DIR"
  if ! nb=$(wa_node); then
    case "$(uname -m)" in aarch64|arm64) a=arm64 ;; *) a=x64 ;; esac
    curl -fsSL -m 300 "https://nodejs.org/dist/$v/node-$v-linux-$a.tar.gz" -o /tmp/sho3eb-node.tgz || { echo '"node download failed"'; return 1; }
    rm -rf "$ROOT/node"; mkdir -p "$ROOT/node"; tar -xzf /tmp/sho3eb-node.tgz -C "$ROOT/node" --strip-components=1 || { echo '"node extract failed"'; return 1; }
    rm -f /tmp/sho3eb-node.tgz; nb="$ROOT/node/bin"
  fi
  base="${RUNNERURL%/*}/wa"
  curl -fsSL -m 60 "$base/server.js?v=$(now)" -o "$WA_DIR/server.js" && curl -fsSL -m 60 "$base/package.json?v=$(now)" -o "$WA_DIR/package.json" || { echo '"gateway download failed"'; return 1; }
  (cd "$WA_DIR" && PATH="$nb:$PATH" npm install --omit=dev --no-audit --no-fund > "$ROOT/logs/wa-install.log" 2>&1) || { jq -nc --arg e "$(tail -n 5 "$ROOT/logs/wa-install.log")" '"npm failed: "+$e'; return 1; }
  [ -s "$WA_DIR/gw.secret" ] || (umask 077; head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40 > "$WA_DIR/gw.secret")
  q "insert into erp_srv_cfg(k,v) values('wa_secret','$(tr -dc 'A-Za-z0-9' < "$WA_DIR/gw.secret")') on conflict(k) do update set v=excluded.v" >/dev/null
  id sho3ebwa >/dev/null 2>&1 || useradd --system --home-dir "$WA_DIR" --shell /usr/sbin/nologin sho3ebwa
  chown -R sho3ebwa: "$WA_DIR"; chmod 600 "$WA_DIR/gw.secret"
  cat > /etc/systemd/system/sho3eb-wa.service <<UNIT
[Unit]
Description=Sho3eb WhatsApp Web gateway (trial)
After=network-online.target
Wants=network-online.target
[Service]
User=sho3ebwa
Group=sho3ebwa
Environment=WA_ROOT=$WA_DIR WA_PORT=3100 WA_API=http://127.0.0.1:${APIPORT:-3000}
WorkingDirectory=$WA_DIR
ExecStart=$nb/node $WA_DIR/server.js
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload; systemctl enable sho3eb-wa >/dev/null 2>&1; systemctl restart sho3eb-wa
  for i in $(seq 1 15); do sleep 3; h=$(curl -s -m 5 http://127.0.0.1:3100/wa/health); echo "$h" | grep -q '"ok":true' && break; done
  echo "$h" | grep -q '"ok":true' || { jq -nc --arg e "$(journalctl -u sho3eb-wa -n 8 --no-pager 2>/dev/null)" '"gateway did not start: "+$e'; return 1; }
  relay_dir; printf 'handle /wa/* {\n  reverse_proxy 127.0.0.1:3100\n}\n' > /etc/caddy/relay.d/_wa.caddy; chmod 644 /etc/caddy/relay.d/_wa.caddy
  RELAY_ERR=''
  if ! relay_caddy_apply; then rm -f /etc/caddy/relay.d/_wa.caddy; relay_caddy_apply >/dev/null 2>&1; jq -nc --arg e "$RELAY_ERR" '{ok:false,err:$e,local:true}'; return 1; fi
  log "wa: gateway installed at https://$ST_DOM/wa"
  jq -nc --arg url "https://$ST_DOM/wa" '{ok:true,url:$url}'
}
run_cmd() { # $1 = command json
  local id cmd res ok=true
  id=$(echo "$1" | jq -r '.id'); cmd=$(echo "$1" | jq -r '.cmd')
  case "$cmd" in
    repair) start_db; start_api; start_tunnel 'manual repair'; pg_ok && PG_OK=true || PG_OK=false; api_ok "$API" API_ERR && API_OK=true || API_OK=false; heal 'manual repair'; res=$(status_json) ;;
    restart_tunnel) start_tunnel 'manual'; res=$(status_json) ;;
    restart_api) start_api; api_ok "$API" API_ERR && API_OK=true || API_OK=false; res=$(status_json) ;;
    restart_db) start_db; start_api; pg_ok && PG_OK=true || PG_OK=false; api_ok "$API" API_ERR && API_OK=true || API_OK=false; res=$(status_json) ;;
    backup) res=$(backup) ;;
    update_db) res=$(update_db) || ok=false ;;
    update_runner) res=$(jq -nc --arg v "$(self_update force)" '$v') ;;
    fix_config) res=$(jq -nc --arg v "$(fix_config)" '$v') ;;
    compact) local b a; b=$(q "select pg_database_size('sho3eb')"); q 'VACUUM (FULL, ANALYZE) erp_docs' >/dev/null; q 'VACUUM ANALYZE' >/dev/null; a=$(q "select pg_database_size('sho3eb')")
             res=$(jq -nc --arg v "database compacted: $((b/1048576)) MB -> $((a/1048576)) MB" '$v'); log "compact $((b/1048576)) -> $((a/1048576)) MB"; LAST_BEAT=0 ;;
    logs) res=$(jq -nc --arg run "$(printf '%s\n' "${RECENT[@]}")" --arg state "url=$URL | api=$API_OK $API_ERR | tunnel=$TUN_OK $TUN_ERR" \
              --arg tunnel "$(tail_f "$TLOG" 25)" --arg tunnel_old "$(tail_f "$TLOG.old" 10)" --arg api "$(journalctl -u sho3eb-api -n 15 --no-pager 2>/dev/null)" \
              --arg backups "$(ls -1t "$ROOT"/backups/*.dump 2>/dev/null | head -n 7 | xargs -r -n1 basename)" '{run:$run,state:$state,tunnel:$tunnel,tunnel_old:$tunnel_old,api:$api,backups:$backups}') ;;
    verify_backup) verify_backup; res=$(jq -nc --arg v "$LAST_VERIFY" '$v') ;;
    keepalive_on) KA_ON=true; res='"keep-alive on"' ;;
    keepalive_off) KA_ON=false; res='"keep-alive off"' ;;
    stable_url) stable_check; res=$(stable_json) ;;
    relay_add) res=$(relay_add "$1") || ok=false ;;
    relay_del) res=$(relay_del "$1") || ok=false ;;
    wa_install) res=$(wa_install) || ok=false ;;
    wa_restart) systemctl restart sho3eb-wa 2>/dev/null; sleep 3; res=$(jq -nc --arg v "$(curl -s -m 8 http://127.0.0.1:3100/wa/health)" '$v') ;;
    wa_logs) res=$(jq -nc --arg v "$(journalctl -u sho3eb-wa -n 40 --no-pager 2>/dev/null; tail -n 15 "$ROOT/logs/wa-install.log" 2>/dev/null)" '$v') ;;
    reboot) res='"rebooting in 1 minute"' ;;
    *) ok=false; res='"unknown command"' ;;
  esac
  [ -z "$res" ] && res='null'
  main_rpc erp_server_cmd_done "$(jq -nc --arg code "$CODE" --arg sec "$SECRET" --argjson id "$id" --argjson ok "$ok" --argjson v "$res" '{_code:$code,_secret:$sec,_id:$id,_ok:$ok,_result:{v:$v}}')" >/dev/null || log "cmd report error"
  log "cmd $cmd ok=$ok"
  [ "$cmd" = reboot ] && [ "$ok" = true ] && shutdown -r +1 'Sho3eb server restart requested from the admin panel'
  if [ "$cmd" = update_runner ] && echo "$res" | grep -q 'updated to'; then RESTART_AFTER=1; fi
}

# ---- permanent link: https://<ip-with-dashes>.sslip.io -> Caddy (auto HTTPS) -> local API. Free, no domain needed.
caddy_bin() { command -v caddy 2>/dev/null || { [ -x /usr/local/bin/caddy ] && echo /usr/local/bin/caddy; }; }
stable_install() {
  [ -n "$(caddy_bin)" ] && return 0
  log 'stable: installing caddy'
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q caddy >/dev/null 2>&1 && [ -n "$(caddy_bin)" ] && return 0
  local a; case "$(uname -m)" in aarch64|arm64) a=arm64 ;; *) a=amd64 ;; esac
  local v t; v=$(curl -fsSL -m 30 https://api.github.com/repos/caddyserver/caddy/releases/latest | jq -r '.tag_name // empty' | sed 's/^v//'); v=${v:-2.8.4}
  t=$(mktemp -d); curl -fsSL -m 180 "https://github.com/caddyserver/caddy/releases/download/v$v/caddy_${v}_linux_$a.tar.gz" -o "$t/c.tgz" && tar -xzf "$t/c.tgz" -C "$t" caddy && install -m 755 "$t/caddy" /usr/local/bin/caddy; rm -rf "$t"
  [ -n "$(caddy_bin)" ] || { ST_ERR='caddy install failed'; return 1; }
  id caddy >/dev/null 2>&1 || useradd --system --home /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy
  return 0
}
stable_ports() { # Oracle Ubuntu images ship iptables rules that reject everything except SSH
  local p; for p in 80 443; do iptables -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT 5 -p tcp -m state --state NEW --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport $p -j ACCEPT; done
  command -v netfilter-persistent >/dev/null && netfilter-persistent save >/dev/null 2>&1
  [ -d /etc/iptables ] && iptables-save > /etc/iptables/rules.v4 2>/dev/null; true
}
stable_check() {
  local ip h; ST_RUNS=$((ST_RUNS+1)); LAST_ST=$(now)
  ip=$(curl -fsS -m 10 https://api.ipify.org 2>/dev/null || curl -fsS -m 10 https://checkip.amazonaws.com 2>/dev/null); ip=$(echo "$ip" | tr -d '[:space:]')
  echo "$ip" | grep -qE '^[0-9]+(\.[0-9]+){3}$' || { ST_OK=false; ST_ERR='no public IPv4'; return 1; }
  local dom="${ip//./-}.sslip.io"
  stable_install || { ST_OK=false; return 1; }
  stable_ports
  if [ "$dom" != "$ST_DOM" ] || ! systemctl is-active --quiet sho3eb-caddy; then
    ST_DOM="$dom"; mkdir -p /etc/caddy /var/lib/caddy; chown caddy: /var/lib/caddy 2>/dev/null
    relay_dir; caddy_tpl "$dom" > /etc/caddy/Sho3eb.caddyfile
    systemctl disable --now caddy >/dev/null 2>&1
    cat > /etc/systemd/system/sho3eb-caddy.service <<UNIT
[Unit]
Description=Sho3eb permanent HTTPS link (Caddy)
After=network-online.target
Wants=network-online.target
[Service]
User=caddy
Group=caddy
Environment=XDG_DATA_HOME=/var/lib/caddy XDG_CONFIG_HOME=/var/lib/caddy
ExecStart=$(caddy_bin) run --config /etc/caddy/Sho3eb.caddyfile --adapter caddyfile
Restart=always
RestartSec=10
AmbientCapabilities=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload; systemctl enable --now sho3eb-caddy >/dev/null 2>&1; systemctl restart sho3eb-caddy; log "stable: caddy for $dom"; sleep 25
  fi
  # a valid certificate is only issued when ports 80/443 are reachable from the internet, so this check proves the whole path
  h=$(curl -s -o /dev/null -w '%{http_code}' -m 20 --resolve "$dom:443:127.0.0.1" -H 'Accept: application/openapi+json' "https://$dom/" 2>/dev/null); h=${h:-000}
  if [ "$h" -ge 200 ] 2>/dev/null && [ "$h" -lt 500 ]; then [ "$ST_OK" = true ] || log "stable: https://$dom is live"; ST_OK=true; ST_ERR=''; return 0; fi
  ST_OK=false; ST_ERR="https://$dom not ready (HTTP $h) - open TCP 80 and 443 (ingress 0.0.0.0/0) in the Oracle VCN security list"
  return 1
}
# ---- relay for other (local) servers: SSH reverse tunnel into this server, published by Caddy at https://<domain>/relay/<code>
#      Safe by design: the new Caddy config is validated first, applied with a graceful reload, and rolled back at once if this
#      server's own link stops answering. sshd itself is not changed (only a restricted, forwarding-only user is added).
RELAY_ERR=''
relay_dir() { mkdir -p /etc/caddy/relay.d; [ -f /etc/caddy/relay.d/_keep.caddy ] || echo '# relay routes (managed by Sho3eb)' > /etc/caddy/relay.d/_keep.caddy; chmod 755 /etc/caddy/relay.d; chmod 644 /etc/caddy/relay.d/*.caddy 2>/dev/null; true; }
caddy_tpl() { printf '{\n  email admin@%s\n}\n%s {\n  encode gzip\n  import /etc/caddy/relay.d/*.caddy\n  handle {\n    reverse_proxy 127.0.0.1:%s\n  }\n}\n' "$1" "$1" "${APIPORT:-3000}"; }
own_link_ok() { local h; h=$(curl -s -o /dev/null -w '%{http_code}' -m 20 --resolve "$1:443:127.0.0.1" -H 'Accept: application/openapi+json' "https://$1/" 2>/dev/null); h=${h:-000}; [ "$h" -ge 200 ] 2>/dev/null && [ "$h" -lt 500 ]; }
caddy_reload() { env XDG_DATA_HOME=/var/lib/caddy XDG_CONFIG_HOME=/var/lib/caddy "$(caddy_bin)" reload --config /etc/caddy/Sho3eb.caddyfile --adapter caddyfile >/dev/null 2>&1 || systemctl restart sho3eb-caddy; }
relay_caddy_apply() {
  local cf=/etc/caddy/Sho3eb.caddyfile dom="$ST_DOM" new
  [ -f "$cf" ] || { RELAY_ERR='this server has no permanent link yet'; return 1; }
  [ -z "$dom" ] && dom=$(grep -m1 -oE '^[0-9a-z.-]+\.sslip\.io' "$cf")
  [ -n "$dom" ] || { RELAY_ERR='permanent link domain unknown'; return 1; }
  relay_dir; new=$(mktemp /tmp/sho3eb-caddy.XXXXXX); caddy_tpl "$dom" > "$new"; chmod 644 "$new"
  if ! runuser -u caddy -- env XDG_DATA_HOME=/var/lib/caddy XDG_CONFIG_HOME=/var/lib/caddy "$(caddy_bin)" validate --config "$new" --adapter caddyfile >/dev/null 2>&1; then rm -f "$new"; RELAY_ERR='new caddy config did not validate - nothing changed'; return 1; fi
  if cmp -s "$new" "$cf"; then rm -f "$new"; caddy_reload; sleep 3; own_link_ok "$dom" && return 0; RELAY_ERR='own link check failed after reload'; return 1; fi
  cp "$cf" "$cf.bak-relay"; install -m 644 "$new" "$cf"; rm -f "$new"; caddy_reload; sleep 4
  if own_link_ok "$dom"; then log "relay: caddy routes applied"; return 0; fi
  cp "$cf.bak-relay" "$cf"; caddy_reload; sleep 3; RELAY_ERR='own link stopped answering with the new config - rolled back'; log "relay: $RELAY_ERR"; return 1
}
relay_add() { # args: code, port, pub
  local code port pub kt kb ak=/var/lib/sho3ebrelay/.ssh/authorized_keys ip
  code=$(echo "$1" | jq -r '.args.code // empty'); port=$(echo "$1" | jq -r '.args.port // empty'); pub=$(echo "$1" | jq -r '.args.pub // empty')
  echo "$code" | grep -qE '^S[0-9]+$' || { echo '"bad code"'; return 1; }
  echo "$port" | grep -qE '^174[0-9]{2}$' || { echo '"bad port"'; return 1; }
  kt=$(echo "$pub" | awk '{print $1}'); kb=$(echo "$pub" | awk '{print $2}')
  [ "$kt" = ssh-ed25519 ] && echo "$kb" | grep -qE '^[A-Za-z0-9+/=]{40,}$' || { echo '"bad public key"'; return 1; }
  id sho3ebrelay >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/sho3ebrelay --shell /usr/sbin/nologin sho3ebrelay || { echo '"could not create relay user"'; return 1; }
  mkdir -p /var/lib/sho3ebrelay/.ssh; touch "$ak"
  { grep -v " sho3eb-$code\$" "$ak" 2>/dev/null; echo "restrict,port-forwarding,permitlisten=\"127.0.0.1:$port\" $kt $kb sho3eb-$code"; } > "$ak.tmp" && mv "$ak.tmp" "$ak"
  chown -R sho3ebrelay: /var/lib/sho3ebrelay/.ssh; chmod 700 /var/lib/sho3ebrelay/.ssh; chmod 600 "$ak"
  relay_dir; printf 'handle_path /relay/%s/* {\n  reverse_proxy 127.0.0.1:%s\n}\n' "$code" "$port" > "/etc/caddy/relay.d/$code.caddy"; chmod 644 "/etc/caddy/relay.d/$code.caddy"
  RELAY_ERR=''
  if ! relay_caddy_apply; then rm -f "/etc/caddy/relay.d/$code.caddy"; jq -nc --arg e "$RELAY_ERR" '{ok:false,err:$e}'; return 1; fi
  ip=$(echo "$ST_DOM" | sed -E 's/\.sslip\.io$//; s/-/./g')
  log "relay: $code added (127.0.0.1:$port)"
  jq -nc --arg url "https://$ST_DOM/relay/$code" --arg host "${ip:-$ST_DOM}" --argjson port "$port" '{ok:true,url:$url,host:$host,user:"sho3ebrelay",port:$port}'
}
relay_del() {
  local code ak=/var/lib/sho3ebrelay/.ssh/authorized_keys; code=$(echo "$1" | jq -r '.args.code // empty'); echo "$code" | grep -qE '^S[0-9]+$' || { echo '"bad code"'; return 1; }
  [ -f "$ak" ] && { grep -v " sho3eb-$code\$" "$ak" > "$ak.tmp"; mv "$ak.tmp" "$ak"; chown sho3ebrelay: "$ak" 2>/dev/null; chmod 600 "$ak"; }
  rm -f "/etc/caddy/relay.d/$code.caddy"; relay_caddy_apply >/dev/null 2>&1; log "relay: $code removed"; echo '"relay removed"'
}
stable_json() { jq -nc --argjson ok "$ST_OK" --arg d "$ST_DOM" --arg e "$ST_ERR" '{stable_ok:$ok,stable_url:(if $d=="" then "" else "https://"+$d end),stable_err:$e}'; }

beat() {
  local mem disk dbb lb os cpu u specs cmds le
  read -r _ mt _ _ _ _ ma <<< "$(free -b | awk '/^Mem:/{print}')"
  read -r dt df <<< "$(df -B1 --output=size,avail / | tail -n 1)"
  dbb=$(q "select pg_database_size('sho3eb')"); dbb=${dbb:-0}
  lb=$(ls -1t "$ROOT"/backups/*.dump 2>/dev/null | head -n 1); [ -n "$lb" ] && lb=$(date -Iseconds -r "$lb" | cut -c1-19)
  os=$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}")
  cpu=$(lscpu 2>/dev/null | awk -F: '/Model name/{gsub(/^ +/,"",$2);print $2;exit}')
  if [ -n "$LAST_ERR" ]; then le="$LAST_ERR"; elif [ "$API_OK" != true ]; then le="api: $API_ERR"; elif [ "$TUN_OK" != true ]; then le="link: $TUN_ERR"; else le=''; fi
  specs=$(jq -nc --arg host "$(hostname)" --arg os "$os" --arg cpu "$cpu" --argjson cores "$(nproc)" \
    --argjson ram "$(awk -v x="${mt:-0}" 'BEGIN{printf "%.1f",x/1073741824}')" --argjson ramf "$(awk -v x="${ma:-0}" 'BEGIN{printf "%.1f",x/1073741824}')" \
    --argjson dt "$(awk -v x="${dt:-0}" 'BEGIN{printf "%.1f",x/1073741824}')" --argjson df "$(awk -v x="${df:-0}" 'BEGIN{printf "%.1f",x/1073741824}')" \
    --argjson dbmb "$(awk -v x="$dbb" 'BEGIN{printf "%.1f",x/1048576}')" --arg boot "$(uptime -s | tr ' ' 'T')" --argjson port "${APIPORT:-3000}" \
    --argjson pg "$PG_OK" --argjson api "$API_OK" --argjson tun "$TUN_OK" --argjson rv "$RUNNER_VER" --argjson heals "$HEALS" --arg lh "$LAST_HEAL" --arg le "$le" \
    --argjson tr "$TUN_RESTARTS" --arg mc "$MY_CODE" --arg st "$STARTED" --arg lb "${lb:-}" --argjson ka "$KA_ON" --argjson kar "$KA_RUNS" --arg lv "$LAST_VERIFY" --argjson sok "$ST_OK" --arg surl "${ST_DOM:+https://$ST_DOM}" --arg serr "$ST_ERR" \
    '{host:$host,os:$os,cpu:$cpu,cores:$cores,ram_gb:$ram,ram_free_gb:$ramf,disk_total_gb:$dt,disk_free_gb:$df,db_mb:$dbmb,boot:$boot,api:$api,api_port:$port,pg_ok:$pg,api_ok:$api,tunnel_ok:$tun,runner:$rv,heals:$heals,last_heal:$lh,last_err:$le,tunnel_restarts:$tr,my_code:$mc,runner_started:$st,last_backup:$lb,keepalive:$ka,keepalive_runs:$kar,last_verify:$lv,platform:"linux",stable_ok:$sok,stable_url:$surl,stable_err:$serr}')
  u=''; [ "$TUN_OK" = true ] && u="$URL"; [ "$ST_OK" = true ] && u="https://$ST_DOM"
  echo "$u" > "$ROOT/current-url.txt"
  main_rpc erp_server_beat "$(jq -nc --arg code "$CODE" --arg sec "$SECRET" --arg url "$u" --argjson specs "$specs" '{_code:$code,_secret:$sec,_url:$url,_specs:$specs}')" | grep -q '"ok"' || { LAST_ERR='heartbeat failed'; log 'error: heartbeat failed'; }
  LAST_BEAT=$(now)
  cmds=$(main_rpc erp_server_cmd_take "$(jq -nc --arg code "$CODE" --arg sec "$SECRET" '{_code:$code,_secret:$sec}')")
  if echo "$cmds" | jq -e 'type=="array"' >/dev/null 2>&1; then
    RESTART_AFTER=''
    while read -r one; do [ -n "$one" ] && run_cmd "$one"; done < <(echo "$cmds" | jq -c '.[]')
    [ -n "$RESTART_AFTER" ] && exit 3  # restart into the new runner only after every taken command has run
  fi
}

log "runner v$RUNNER_VER started"
while true; do
  # 1) database
  if pg_ok; then PG_OK=true; PG_FAIL=0; else PG_OK=false; PG_FAIL=$((PG_FAIL+1)); systemctl start postgresql; if [ $PG_FAIL -ge 3 ]; then start_db; heal 'database restarted'; PG_FAIL=0; fi; pg_ok && PG_OK=true; fi
  # 2) local API
  if api_ok "$API" API_ERR; then API_OK=true; API_FAIL=0
  else API_OK=false; log "api check failed: $API_ERR"; API_FAIL=$((API_FAIL+1)); if [ $API_FAIL -ge 2 ]; then start_api; heal 'api restarted'; API_FAIL=0; api_ok "$API" API_ERR && API_OK=true; fi; fi
  # 3) public link (Cloudflare tunnel)
  if ! systemctl is-active --quiet sho3eb-tunnel; then start_tunnel 'service not running'; heal 'tunnel started'
  else
    u=$(tun_url); [ -n "$u" ] && URL="$u"
    if [ -n "$URL" ] && api_ok "$URL" TUN_ERR; then TUN_OK=true; TUN_FAIL=0; LAST_ERR=''
    else
      TUN_OK=false; [ -z "$URL" ] && TUN_ERR='no public link in tunnel.log yet'
      TUN_FAIL=$((TUN_FAIL+1)); log "public link check failed ($URL): $TUN_ERR"
      age=$(( $(now) - TUN_START )); since=$(( $(now) - LAST_TUN_RESTART ))
      if [ $TUN_RESTARTS -gt 8 ]; then wait=600; elif [ $TUN_RESTARTS -gt 4 ]; then wait=240; else wait=90; fi
      if { tun_dead || { [ $TUN_FAIL -ge 3 ] && [ $age -gt 90 ]; }; } && [ $since -gt $wait ]; then
        if net_ok; then if tun_dead; then start_tunnel 'tunnel expired on Cloudflare'; else start_tunnel 'public link not answering'; fi; heal 'tunnel replaced'
        else LAST_ERR='no internet connection'; fi
      fi
    fi
    if [ "$TUN_OK" = true ] && [ $(( $(now) - LAST_TUN_RESTART )) -gt 1800 ]; then TUN_RESTARTS=0; fi
  fi
  # 3a) permanent link: every 5 min while not live, every 15 min once live
  if [ "$PG_OK" = true ] && [ $(( $(now) - LAST_ST )) -ge $([ "$ST_OK" = true ] && echo 900 || echo 300) ]; then stable_check >/dev/null 2>&1; fi
  # 3b) configuration integrity (at start and every hour)
  if [ "$PG_OK" = true ] && [ $(( $(now) - LAST_CFG )) -ge 3600 ]; then LAST_CFG=$(now); fix_config >/dev/null; fi
  # 4) heartbeat + remote commands (every minute)
  if [ $(( $(now) - LAST_BEAT )) -ge 55 ]; then beat; fi
  # 5) daily backup + daily self-update check
  d=$(date +%Y-%m-%d)
  if [ "$d" != "$LAST_BACKUP_DAY" ] && [ "$(date +%-H)" -ge 2 ]; then ls "$ROOT"/backups/sho3eb-"$d"*.dump >/dev/null 2>&1 || backup >/dev/null; LAST_BACKUP_DAY="$d"; fi
  if [ "$d" != "$LAST_VERIFY_DAY" ] && [ "$(date +%-H)" -ge 4 ] && [ "$PG_OK" = true ]; then LAST_VERIFY_DAY="$d"; verify_backup; fi
  # 6) cloud idle-reclaim protection
  if [ "$KA_ON" = true ] && [ $(( $(now) - LAST_KA )) -ge 600 ]; then keepalive; fi
  if [ $(( $(now) - LAST_UPD )) -ge 86400 ]; then LAST_UPD=$(now); r=$(self_update); case "$r" in updated*) exit 3 ;; esac; fi
  sleep 30
done
