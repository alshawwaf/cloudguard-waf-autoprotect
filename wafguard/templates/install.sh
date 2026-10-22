# ---- wafguard install body ----
# wafguard prepends the WG_* variables and wraps this body in a function that is
# called with stdin from /dev/null (so no command can swallow the script).
# Builds: NGINX reverse proxy -> CloudGuard WAF nano-agent attachment -> your upstream.
# Idempotent: safe to run again. Prints WAFGUARD_* markers for the CLI.
set -euo pipefail
export LC_ALL=C
[ "$(id -u)" -eq 0 ] || { echo "WAFGUARD_ERROR=run as root (or give the ssh user passwordless sudo)"; exit 1; }
STATE_DIR=/opt/wafguard
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"
CONF=/etc/nginx/conf.d/wafguard.conf
TUNNEL_UNIT=/etc/systemd/system/wafguard-tunnel.service
DEMO_UNIT=/etc/systemd/system/wafguard-demo.service
log() { echo "[wafguard] $*" >&2; }
warn() { echo "WAFGUARD_WARNING=$*"; }

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    # Fresh Ubuntu VMs often hold the dpkg lock for unattended upgrades: wait for it.
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -y -q update >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -y -q install "$@" >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf -y -q install "$@" >/dev/null
  elif command -v yum >/dev/null 2>&1; then yum -y -q install "$@" >/dev/null
  else echo "WAFGUARD_ERROR=no supported package manager (apt, dnf, yum)"; exit 1; fi
}
fetch() { if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"; else wget -q "$1" -O "$2"; fi; }

# 1. NGINX ---------------------------------------------------------------------
if ! command -v nginx >/dev/null 2>&1; then
  log "installing nginx"
  pkg_install nginx
  touch "$STATE_DIR/installed-nginx"
  # Debian/Ubuntu enable a default site on :80. It is not part of this setup and
  # would stop NGINX from starting when port 80 is already taken.
  rm -f /etc/nginx/sites-enabled/default
fi
command -v curl >/dev/null 2>&1 || pkg_install curl

# SELinux (RHEL family): let NGINX reach upstreams and listen on the wafguard ports.
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" != "Disabled" ]; then
  setsebool -P httpd_can_network_connect 1 >/dev/null 2>&1 || warn "could not set SELinux boolean httpd_can_network_connect"
  command -v semanage >/dev/null 2>&1 || pkg_install policycoreutils-python-utils >/dev/null 2>&1 || true
  if command -v semanage >/dev/null 2>&1; then
    for p in "$WG_LISTEN_PORT" "$WG_ECHO_PORT" ${WG_TLS_CERT:+"$WG_TLS_PORT"}; do
      semanage port -a -t http_port_t -p tcp "$p" >/dev/null 2>&1 \
        || semanage port -m -t http_port_t -p tcp "$p" >/dev/null 2>&1 || true
    done
  else
    warn "semanage not available; SELinux may block NGINX on port ${WG_LISTEN_PORT}"
  fi
  echo "WAFGUARD_SELINUX=configured"
fi

# 2. Optional demo upstream (a tiny local site, for testing without your own app)
if [ "$WG_DEMO" = "1" ]; then
  mkdir -p "$STATE_DIR/demo"
  cat > "$STATE_DIR/demo/index.html" <<'HTML'
<!doctype html><html><head><meta charset="utf-8"><title>wafguard demo site</title></head>
<body style="font-family:sans-serif;max-width:40em;margin:3em auto">
<h1>wafguard demo site</h1>
<p>This page is served by a local demo upstream behind CloudGuard WAF.</p>
<p>If you can read this, the WAF allowed your request.</p></body></html>
HTML
  chmod 755 "$STATE_DIR" "$STATE_DIR/demo"
  cat > "$DEMO_UNIT" <<UNIT
[Unit]
Description=wafguard demo upstream
After=network.target
[Service]
WorkingDirectory=${STATE_DIR}/demo
ExecStart=/usr/bin/env python3 -m http.server ${WG_DEMO_PORT} --bind 127.0.0.1
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable wafguard-demo >/dev/null 2>&1
  systemctl restart wafguard-demo
  echo "WAFGUARD_DEMO=http://127.0.0.1:${WG_DEMO_PORT}"
elif [ -f "$DEMO_UNIT" ]; then
  systemctl disable --now wafguard-demo >/dev/null 2>&1 || true
  rm -f "$DEMO_UNIT"; systemctl daemon-reload
  echo "WAFGUARD_DEMO=removed"
fi

# 3. NGINX site ------------------------------------------------------------------
CA_BUNDLE=""
for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem; do
  [ -f "$f" ] && { CA_BUNDLE="$f"; break; }
done
case "$WG_UPSTREAM" in
  https://*) if [ "$WG_TLS_VERIFY" = "1" ] && [ -z "$CA_BUNDLE" ]; then
               warn "no CA bundle found: the upstream certificate is NOT verified (install ca-certificates)"
             fi ;;
esac
# Listen on IPv6 too when the host has it (otherwise IPv6 clients are refused).
HAVE_V6=0
[ -f /proc/net/if_inet6 ] && HAVE_V6=1

listen_lines() {  # $1 = "" or " default_server"
  echo "    listen ${WG_LISTEN_PORT}$1;"
  [ "$HAVE_V6" = "1" ] && echo "    listen [::]:${WG_LISTEN_PORT}$1;"
  if [ -n "$WG_TLS_CERT" ]; then
    echo "    listen ${WG_TLS_PORT} ssl$1;"
    [ "$HAVE_V6" = "1" ] && echo "    listen [::]:${WG_TLS_PORT} ssl$1;"
    echo "    ssl_certificate ${WG_TLS_CERT};"
    echo "    ssl_certificate_key ${WG_TLS_KEY};"
  fi
  return 0
}

render_conf() {
  local names="$1"
  # Long host names (for example quick-tunnel names) overflow NGINX's default
  # server_names hash bucket. Raise it unless the host's own config sets it.
  if ! grep -Eqs '^[[:space:]]*server_names_hash_bucket_size' /etc/nginx/nginx.conf \
       $(ls /etc/nginx/conf.d/*.conf 2>/dev/null | grep -v '/wafguard.conf$'); then
    echo "server_names_hash_bucket_size 128;"
  fi
  if [ "$WG_HEADER_LOG" = "1" ]; then
    cat <<'NGX'
log_format wafguard escape=json '{"t":"$time_iso8601","src":"$remote_addr","req":"$request","status":$status,"host":"$host","ua":"$http_user_agent","xff":"$http_x_forwarded_for","cf_ip":"$http_cf_connecting_ip","cf_country":"$http_cf_ipcountry","accept":"$http_accept","lang":"$http_accept_language","sec_ch_ua":"$http_sec_ch_ua","sec_ch_ua_platform":"$http_sec_ch_ua_platform","sec_ch_ua_mobile":"$http_sec_ch_ua_mobile","sec_fetch_site":"$http_sec_fetch_site","sec_fetch_mode":"$http_sec_fetch_mode","sec_fetch_dest":"$http_sec_fetch_dest","referer":"$http_referer","via":"$http_via","from":"$http_from","signature_agent":"$http_signature_agent","signature":"$http_signature"}';
NGX
  fi
  # Default server: a request for any host the WAF asset does not cover is
  # refused here, so it can never reach the site without inspection.
  echo "server {"
  listen_lines " default_server"
  echo "    server_name _;"
  echo "    return 421;"
  echo "}"
  echo "server {"
  listen_lines ""
  echo "    server_name ${names};"
  if [ "$WG_HEADER_LOG" = "1" ]; then echo "    access_log /var/log/nginx/wafguard.log wafguard;"; fi
  echo "    client_max_body_size 50m;"
  if [ -n "$WG_ECHO_PATH" ]; then
    # Proxied (not 'return'): content answered by NGINX itself in the rewrite phase
    # is NOT inspected by the WAF attachment, so the echo goes through a hop.
    echo "    location = ${WG_ECHO_PATH} {"
    echo "        proxy_pass http://127.0.0.1:${WG_ECHO_PORT};"
    echo "        proxy_set_header Host \$host;"
    echo "    }"
  fi
  echo "    location / {"
  echo "        proxy_pass ${WG_UPSTREAM};"
  if [ "$WG_HOST_HEADER" = "upstream" ]; then echo "        proxy_set_header Host \$proxy_host;"
  else echo "        proxy_set_header Host \$host;"; fi
  case "$WG_UPSTREAM" in
    https://*)
      echo "        proxy_ssl_server_name on;"
      if [ "$WG_TLS_VERIFY" = "1" ] && [ -n "$CA_BUNDLE" ]; then
        echo "        proxy_ssl_verify on;"
        echo "        proxy_ssl_verify_depth 4;"
        echo "        proxy_ssl_trusted_certificate ${CA_BUNDLE};"
      fi ;;
  esac
  echo "        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;"
  echo "        proxy_set_header X-Forwarded-Proto \$scheme;"
  echo "        proxy_http_version 1.1;"
  echo "    }"
  echo "}"
  if [ -n "$WG_ECHO_PATH" ]; then
    cat <<NGX
server {
    listen 127.0.0.1:${WG_ECHO_PORT};
    access_log off;
    location / {
        default_type text/plain;
        return 200 "wafguard header echo\nUser-Agent: \$http_user_agent\nAccept: \$http_accept\nAccept-Language: \$http_accept_language\nSec-CH-UA: \$http_sec_ch_ua\nSec-CH-UA-Platform: \$http_sec_ch_ua_platform\nSec-CH-UA-Mobile: \$http_sec_ch_ua_mobile\nSec-Fetch-Mode: \$http_sec_fetch_mode\nX-Forwarded-For: \$http_x_forwarded_for\nSignature-Agent: \$http_signature_agent\n";
    }
}
NGX
  fi
}

install_conf() {
  local names="$1" tmp="$CONF.wafguard-new" backup=""
  render_conf "$names" > "$tmp"
  if [ -f "$CONF" ] && cmp -s "$tmp" "$CONF"; then rm -f "$tmp"; return 0; fi
  if [ -f "$CONF" ]; then backup="$CONF.wafguard-bak"; cp -p "$CONF" "$backup"; fi
  mv "$tmp" "$CONF"
  if ! nginx -t >/dev/null 2>&1; then
    local why
    why=$(nginx -t 2>&1 | tail -2 | tr '\n' ' ' || true)
    if [ -n "$backup" ]; then mv "$backup" "$CONF"; else rm -f "$CONF"; fi
    echo "WAFGUARD_ERROR=nginx rejected the generated configuration (previous state restored): $why"
    exit 1
  fi
  rm -f "$backup"
  systemctl enable nginx >/dev/null 2>&1 || true
  if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl restart nginx; fi
}

# Hosts from [waf] urls; the tunnel host (if any) is added once it is known.
NAMES="${WG_SERVER_NAMES:-}"
install_conf "${NAMES:-wafguard-pending.invalid}"
echo "WAFGUARD_NGINX=listening on ${WG_LISTEN_PORT}${WG_TLS_CERT:+ and ${WG_TLS_PORT} (tls)}"

# 4. Optional port redirect (public port -> NGINX). Rules are rebuilt on every run.
remove_redirects() {
  local t
  for t in iptables ip6tables; do
    command -v "$t" >/dev/null 2>&1 || continue
    "$t" -t nat -S PREROUTING 2>/dev/null | grep -- '--comment wafguard' | sed 's/^-A //' \
      | while read -r -a args; do "$t" -t nat -D PREROUTING "${args[@]:1}" 2>/dev/null || true; done || true
  done
}
remove_redirects
if [ "${WG_REDIRECT_FROM:-0}" != "0" ]; then
  RULE=(-p tcp --dport "$WG_REDIRECT_FROM" -m comment --comment wafguard -j REDIRECT --to-ports "$WG_LISTEN_PORT")
  [ -n "$WG_REDIRECT_IF" ] && RULE=(-i "$WG_REDIRECT_IF" "${RULE[@]}")
  V4=("${RULE[@]}")
  [ -n "$WG_REDIRECT_EXCLUDE" ] && V4=(! -s "$WG_REDIRECT_EXCLUDE" "${V4[@]}")
  iptables -t nat -I PREROUTING 1 "${V4[@]}"
  if command -v ip6tables >/dev/null 2>&1; then
    if [ -z "$WG_REDIRECT_EXCLUDE" ]; then ip6tables -t nat -I PREROUTING 1 "${RULE[@]}" 2>/dev/null || warn "IPv6 redirect could not be added"
    else warn "IPv6 traffic to port ${WG_REDIRECT_FROM} is not redirected (redirect_exclude_cidr is IPv4)"; fi
  fi
  echo "WAFGUARD_REDIRECT=${WG_REDIRECT_FROM}->${WG_LISTEN_PORT}"
  warn "the port redirect is not persistent across reboots; save it with your distribution's firewall tool"
fi

# 5. CloudGuard WAF nano-agent ----------------------------------------------------
install_agent() {
  [ -n "${WAFGUARD_TOKEN:-}" ] || { echo "WAFGUARD_ERROR=agent token missing"; exit 1; }
  log "installing CloudGuard WAF nano-agent (official installer from sc1.checkpoint.com)"
  fetch https://sc1.checkpoint.com/nanoagent/nanoegg "$STATE_DIR/nanoegg"
  chmod 700 "$STATE_DIR/nanoegg"
  if "$STATE_DIR/nanoegg" --install --token "$WAFGUARD_TOKEN" > "$STATE_DIR/agent-install.log" 2>&1; then
    touch "$STATE_DIR/installed-agent"
  else
    tail -5 "$STATE_DIR/agent-install.log" >&2
    echo "WAFGUARD_ERROR=agent installer failed, see $STATE_DIR/agent-install.log"
    exit 1
  fi
}
agent_profile() { cpnano -s 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | sed -n 's/^Profile ID: *//p' | head -1; }

if command -v cpnano >/dev/null 2>&1; then
  CURRENT=$(agent_profile || true)
  if [ -n "$WG_PROFILE_ID" ] && [ -n "$CURRENT" ] && [ "$CURRENT" != "$WG_PROFILE_ID" ]; then
    if [ -f "$STATE_DIR/installed-agent" ] || [ "$WG_REREGISTER" = "1" ]; then
      log "the agent is registered to another profile; re-registering it"
      # 'cpnano -u' prompts on stdin; use the agent's non-interactive uninstaller.
      if [ -x /etc/cp/scripts/cp-agent-uninstall.sh ]; then
        /etc/cp/scripts/cp-agent-uninstall.sh >/dev/null 2>&1 || true
      else
        printf 'y\n' | cpnano -u >/dev/null 2>&1 || true
      fi
      if command -v cpnano >/dev/null 2>&1; then
        echo "WAFGUARD_ERROR=could not remove the agent registered to the other profile"
        exit 1
      fi
      install_agent
      echo "WAFGUARD_AGENT=re-registered"
    else
      echo "WAFGUARD_ERROR=the CloudGuard agent on this host is registered to another profile; set [host] reregister_agent = true to move it"
      exit 1
    fi
  else
    echo "WAFGUARD_AGENT=already-installed"
  fi
else
  install_agent
  echo "WAFGUARD_AGENT=installed"
fi
unset WAFGUARD_TOKEN
# The NGINX attachment module arrives with the agent's first policy (after the
# first enforce) and the agent then adds load_module to nginx.conf itself.
# 'wafguard apply' confirms it after enforcing; here we only report the state.
if grep -qs ngx_cp_attachment /etc/nginx/nginx.conf /etc/nginx/modules-enabled/*; then
  echo "WAFGUARD_ATTACHMENT=loaded"
else
  echo "WAFGUARD_ATTACHMENT=pending (arrives with the first policy)"
fi

# 6. Optional Cloudflare quick tunnel (public HTTPS on 443 without a domain; testing only)
tunnel_url() {
  local u inv
  u=$(curl -s --max-time 3 "http://127.0.0.1:${WG_TUNNEL_METRICS_PORT}/quicktunnel" 2>/dev/null \
      | grep -o '"hostname":"[a-z0-9-]*\.trycloudflare\.com"' | cut -d'"' -f4 || true)
  if [ -n "$u" ]; then echo "https://$u"; return 0; fi
  # Fallback: this run's journal only (older runs had other URLs).
  inv=$(systemctl show -p InvocationID --value wafguard-tunnel 2>/dev/null || true)
  [ -n "$inv" ] || return 0
  journalctl "_SYSTEMD_INVOCATION_ID=$inv" --no-pager -o cat 2>/dev/null \
    | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | grep -v '^https://api\.' | tail -1 || true
}

if [ "$WG_TUNNEL" = "1" ]; then
  if ! command -v cloudflared >/dev/null 2>&1; then
    ARCH=$(uname -m); case "$ARCH" in x86_64) A=amd64;; aarch64|arm64) A=arm64;; *) A=amd64;; esac
    if command -v dpkg >/dev/null 2>&1; then
      fetch "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${A}.deb" "$STATE_DIR/cloudflared.deb"
      dpkg -i "$STATE_DIR/cloudflared.deb" >/dev/null
    else
      fetch "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${A}.rpm" "$STATE_DIR/cloudflared.rpm"
      rpm -i "$STATE_DIR/cloudflared.rpm" >/dev/null
    fi
    touch "$STATE_DIR/installed-cloudflared"
  fi
  CF=$(command -v cloudflared)
  NEW_UNIT=$(cat <<UNIT
[Unit]
Description=wafguard Cloudflare quick tunnel to the WAF-protected NGINX
After=network-online.target nginx.service
[Service]
ExecStart=${CF} tunnel --no-autoupdate --metrics 127.0.0.1:${WG_TUNNEL_METRICS_PORT} --url http://127.0.0.1:${WG_LISTEN_PORT}
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
)
  RESTART=0
  if [ ! -f "$TUNNEL_UNIT" ] || [ "$(cat "$TUNNEL_UNIT")" != "$NEW_UNIT" ]; then
    printf '%s\n' "$NEW_UNIT" > "$TUNNEL_UNIT"
    systemctl daemon-reload
    RESTART=1
  fi
  systemctl enable wafguard-tunnel >/dev/null 2>&1
  if [ "$RESTART" = "1" ] || ! systemctl is-active --quiet wafguard-tunnel; then
    systemctl restart wafguard-tunnel
  fi
  URL=""
  for _ in $(seq 1 45); do
    URL=$(tunnel_url)
    [ -n "$URL" ] && break
    sleep 2
  done
  if [ -n "$URL" ]; then
    echo "WAFGUARD_TUNNEL_URL=$URL"
    TUNNEL_HOST=${URL#https://}
    # The known tunnel host may already be in NAMES (pre-seeded by wafguard):
    # then the config is already final and NGINX is not reloaded again.
    case " ${NAMES} " in
      *" ${TUNNEL_HOST} "*) FINAL_NAMES="$NAMES" ;;
      *) FINAL_NAMES=$(echo "${NAMES} ${TUNNEL_HOST}" | xargs) ;;
    esac
    install_conf "$FINAL_NAMES"
  else
    warn "tunnel URL not found yet (journalctl -u wafguard-tunnel)"
  fi
elif [ -f "$TUNNEL_UNIT" ]; then
  systemctl disable --now wafguard-tunnel >/dev/null 2>&1 || true
  rm -f "$TUNNEL_UNIT"; systemctl daemon-reload
  echo "WAFGUARD_TUNNEL=removed"
fi

# 7. Final sanity check
if command -v ss >/dev/null 2>&1 && ! ss -ltn 2>/dev/null | grep -q ":${WG_LISTEN_PORT} "; then
  warn "nothing is listening on port ${WG_LISTEN_PORT}; check 'systemctl status nginx'"
fi
echo "WAFGUARD_DONE=1"
