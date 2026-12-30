#!/usr/bin/env bash
# Run from repository root: bash tests/acl_startup_regression.sh
# Exercise the real function bodies with mocked OpenWrt commands; no host
# firewall, DNS, daemon, or UCI modifications occur.
set -u
app=${1:-luci-app-passwall2/root/usr/share/passwall2/app.sh}
# The top-level script sources OpenWrt libraries and dispatches commands.
# Source only the complete functions under test.
eval "$(sed -n '/^start() {$/,/^}$/p; /^acl_node() {$/,/^}$/p' "$app")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
APP_PATH=$work
TMP_PATH=$work
TMP_ACL_PATH=$work
TMP_BIN_PATH=$work
TMP_SCRIPT_FUNC_PATH=$work
TMP_ROUTE_PATH=$work
TMP_PATH2=$work
TRACE=$work/trace
LOG_FILE=$work/passwall.log
touch "$TRACE"
record() { printf '%s\n' "$*" >> "$TRACE"; }
fail() { printf '%s\n' "$*" >&2; exit 1; }
busybox() { return 1; }
mkdir() { :; }
ulimit() { :; }
get_config() { ENABLED_DEFAULT_ACL=0; ENABLED_ACLS=1; ENABLED=0; }
check_run_environment() { USE_TABLES=nftables; }
config_n_get() {
	case "$2" in
		type) echo Xray ;;
		dns_redirect) echo 0 ;;
		*) echo "${3:-}" ;;
	esac
}
lua() {
	record "lua $*"
	case "$1" in
		*/app_acl.lua) echo "mock configuration error" >&2; return 1 ;;
		*) return 0 ;;
	esac
}
start_haproxy() { record haproxy; }
start_socks() { record socks; }
set_cache_var() { :; }
printf 'record firewall\n' > "$APP_PATH/nftables.sh"
sysctl() { record sysctl; }
run_process_queue() { record queue; }
start_crontab() { record cron; }
log() { record "log $*"; }
log_i18n() { record "log $*"; }
echolog() { :; }
jsonfilter() { echo acl_default; }
uci() { :; }
json_init() { :; }
json_add_string() { :; }
json_dump() { echo '{}'; }
run_xray() { return 0; }
get_new_port() { echo 2003; }
run_copy_dnsmasq() { record "copy $*"; }
CONFIG=passwall2
XRAY_BIN=xray
SINGBOX_BIN=""
AUTO_DNS=192.0.2.1
DIRECT_DNS_DNSMASQ_SERVER=""
DEFAULT_DNSMASQ_CONF_PATH=$work
DEFAULT_DNSMASQ_CONF=$work/dnsmasq.conf
ACL_JSON='{}'
PROXY_IPV6=0
# app.sh normally sets these before calling start; mock optional shell vars.
set +u

if start normal; then fail "ACL generator failure must abort startup"; fi
grep -q 'startup cancelled' "$TRACE" || fail "missing failure log"
grep -q 'mock configuration error' "$LOG_FILE" || fail "generator error was not logged"
if grep -Eq '^(haproxy|socks|firewall|sysctl|queue|cron)$' "$TRACE"; then
	fail "side effect occurred after ACL generation failure"
fi

for global in 0 1; do
	: > "$TRACE"
	ENABLED_DEFAULT_ACL=$global
	printf '%s\n' 'flag="acl_default" node="main" dns_listen_port="2002" socks_port="1080"' > "$TMP_ACL_PATH/acl_node_acl_default"
	# Background helper is an inert temporary script.
	printf '#!/bin/sh\nexit 0\n' > "$APP_PATH/lease2hosts.sh"
	chmod +x "$APP_PATH/lease2hosts.sh"
	acl_node
	wait
	if [ "$global" = 0 ]; then
		grep -q '^copy ' "$TRACE" || fail "ACL-only node needs dedicated DNS"
		if grep -q 'helper_dnsmasq.lua' "$TRACE"; then fail "ACL-only node rewrote global DNS"; fi
	else
		grep -q 'helper_dnsmasq.lua stretch' "$TRACE" || fail "global DNS setting ignored"
		if grep -q '^copy ' "$TRACE"; then fail "unexpected dedicated DNS for global node"; fi
	fi
done
echo "PASS: 3 startup/DNS scenarios"
