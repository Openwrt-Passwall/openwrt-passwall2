#!/bin/sh
# Use the actual startup function with isolated service stubs.
set -e
eval "$(sed -n '/^start_haproxy() {$/,/^}$/p' luci-app-passwall2/root/usr/share/passwall2/app.sh)"
APP_PATH=/usr/share/passwall2
TMP_PATH=/tmp/passwall2
config_n_get() {
	case "$2" in
		balancing_enable) echo 1 ;;
		balancingStrategy) echo "$mode" ;;
		*) echo "$3" ;;
	esac
}
first_type() { echo "$binary"; }
log_i18n() { :; }
lua() { return "$generation"; }
ln_run() { launched="$launched $3"; }
binary=/usr/sbin/haproxy
generation=0
for mode in roundrobin source leastconn random smart; do
	launched=
	start_haproxy
	expected=" haproxy"
	if [ "$mode" = smart ]; then expected="$expected haproxy_smart"; fi
	[ "$launched" = "$expected" ]
done
launched=
generation=1
if start_haproxy; then exit 1; fi
[ -z "$launched" ]
generation=0
binary=
if start_haproxy; then exit 1; fi
[ -z "$launched" ]
echo "PASS startup strategy isolation, missing binary and generator failure"
binary=/usr/sbin/haproxy
mode=smart
launched=
ln_run() { launched="$launched $3"; return 1; }
if start_haproxy; then exit 1; fi
[ "$launched" = " haproxy" ]
echo "PASS no orphan smart worker on launcher failure"
