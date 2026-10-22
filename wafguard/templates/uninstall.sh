# ---- wafguard uninstall body ----
# wafguard prepends the WG_* variables and wraps this body in a function that is
# called with stdin from /dev/null. Reverses install.sh. Packages are removed
# only if wafguard installed them (marker files in /opt/wafguard).
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "WAFGUARD_ERROR=run as root"; exit 1; }
STATE_DIR=/opt/wafguard

for unit in wafguard-tunnel wafguard-demo; do
  if [ -f "/etc/systemd/system/${unit}.service" ]; then
    systemctl disable --now "$unit" >/dev/null 2>&1
    rm -f "/etc/systemd/system/${unit}.service"
  fi
done
systemctl daemon-reload

# Port redirect rules tagged 'wafguard' (IPv4 and IPv6), without eval.
for t in iptables ip6tables; do
  command -v "$t" >/dev/null 2>&1 || continue
  "$t" -t nat -S PREROUTING 2>/dev/null | grep -- '--comment wafguard' | sed 's/^-A //' \
    | while read -r -a args; do "$t" -t nat -D PREROUTING "${args[@]:1}" 2>/dev/null; done
done

rm -f /etc/nginx/conf.d/wafguard.conf /etc/nginx/conf.d/wafguard.conf.wafguard-new /etc/nginx/conf.d/wafguard.conf.wafguard-bak

AGENT_REMOVED=0
if [ "$WG_REMOVE_PACKAGES" = "1" ] && [ -f "$STATE_DIR/installed-agent" ] && command -v cpnano >/dev/null 2>&1; then
  # 'cpnano -u' asks "Are you sure? (Y/N)" on stdin; call the agent's own
  # non-interactive uninstaller instead.
  if [ -x /etc/cp/scripts/cp-agent-uninstall.sh ]; then
    /etc/cp/scripts/cp-agent-uninstall.sh >/dev/null 2>&1 || true
  else
    printf 'y\n' | cpnano -u >/dev/null 2>&1 || true
  fi
  if command -v cpnano >/dev/null 2>&1; then
    echo "WAFGUARD_WARNING=the agent uninstaller did not remove cpnano"
  else
    AGENT_REMOVED=1
    echo "WAFGUARD_AGENT=removed"
  fi
fi
# Drop the attachment's load_module line only when the agent is really gone,
# so an existing NGINX keeps starting. (Module paths differ per distribution.)
if [ "$AGENT_REMOVED" = "1" ] || ! command -v cpnano >/dev/null 2>&1; then
  for f in /etc/nginx/nginx.conf /etc/nginx/modules-enabled/*; do
    [ -f "$f" ] && grep -q ngx_cp_attachment_module "$f" && sed -i '/ngx_cp_attachment_module/d' "$f"
  done
fi

if [ "$WG_REMOVE_PACKAGES" = "1" ] && [ -f "$STATE_DIR/installed-cloudflared" ]; then
  if command -v dpkg >/dev/null 2>&1; then dpkg -r cloudflared >/dev/null 2>&1; else rpm -e cloudflared >/dev/null 2>&1; fi
  echo "WAFGUARD_TUNNEL=removed"
fi

if [ "$WG_REMOVE_PACKAGES" = "1" ] && [ -f "$STATE_DIR/installed-nginx" ]; then
  systemctl disable --now nginx >/dev/null 2>&1
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -y -q purge nginx nginx-common nginx-core >/dev/null 2>&1
  else
    dnf -y -q remove nginx >/dev/null 2>&1 || yum -y -q remove nginx >/dev/null 2>&1
  fi
  echo "WAFGUARD_NGINX=removed"
else
  if nginx -t >/dev/null 2>&1; then systemctl reload nginx >/dev/null 2>&1; fi
  echo "WAFGUARD_NGINX=site removed"
fi
rm -rf "$STATE_DIR"
echo "WAFGUARD_DONE=1"
