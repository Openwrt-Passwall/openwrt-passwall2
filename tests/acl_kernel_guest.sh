#!/bin/sh
# Intended only as PID 1 of the isolated QEMU kernel regression VM.
set -eu
[ "$$" = 1 ] || { echo "Refusing to run outside test VM" >&2; exit 1; }
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
grep -qw pw2_acl_test=1 /proc/cmdline || exit 1
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mkdir -p /dev
[ -c /dev/null ] || mknod /dev/null c 1 3
[ -c /dev/urandom ] || mknod /dev/urandom c 1 9
[ -c /dev/random ] || mknod /dev/random c 1 8
mkdir -p /run /tmp/direct /tmp/proxy
trap 'echo "PW2 FAIL"; poweroff -f' EXIT
kmodloader
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
. /etc/openwrt_release
echo "PW2 RELEASE $DISTRIB_RELEASE $(uname -r)"
printf 'DIRECT\n' > /tmp/direct/index.html
printf 'PROXY\n' > /tmp/proxy/index.html
uhttpd -f -p 0.0.0.0:18080 -h /tmp/direct &
uhttpd -f -p 0.0.0.0:2001 -h /tmp/proxy &
dnsmasq --conf-file=/dev/null --keep-in-foreground --log-facility=- --log-queries --no-resolv --no-hosts --address=/acl-test.invalid/192.0.2.1 --port=53 --listen-address=10.0.2.15 --bind-interfaces --user=root --group=root --pid-file=/tmp/dns-direct.pid &
dnsmasq --conf-file=/dev/null --keep-in-foreground --log-facility=- --log-queries --no-resolv --no-hosts --address=/acl-test.invalid/192.0.2.2 --port=2003 --listen-address=10.0.2.15 --bind-interfaces --user=root --group=root --pid-file=/tmp/dns-proxy.pid &
sleep 1

cd /work
base=luci-app-passwall2/root/usr/share/passwall2
extract() { sed -n "/^$2() {$/,/^}$/p" "$1"; }
for fn in factor REDIRECT load_acl; do eval "$(extract "$base/nftables.sh" "$fn")"; done
eval "$(extract "$base/utils.sh" has_1_65535)"
log() { :; }
log_i18n() { :; }
i18n() { printf '%s' "$1"; }
acl_node() { :; }
gen_shunt_list() { :; }
add_shunt_t_rule() { :; }
get_cache_var() { [ "$1" != ACL_acl_default_dns_port ] || echo 2003; }
jsonfilter() { printf 'rule1\nacl_default\n'; }
nft() {
	command nft "$@" || { touch /tmp/nft-failed; return 1; }
}
TMP_ACL_PATH=/tmp/acl
mkdir -p "$TMP_ACL_PATH/rule1" "$TMP_ACL_PATH/acl_default"
cat > "$TMP_ACL_PATH/acl_default/var" <<'VAR'
flag="acl_default"
remarks="Default"
local_proxy="0"
client_proxy="0"
VAR
printf 'any\n' > "$TMP_ACL_PATH/acl_default/source_list"
cat > "$TMP_ACL_PATH/rule1/var" <<'VAR'
flag="rule1"
remarks="Shared"
local_proxy="0"
client_proxy="1"
node="main"
node_remarks="Main"
use="acl_default"
redir_port="2001"
tcp_redir_ports="18080"
udp_no_redir_ports="1:65535"
VAR
NFTABLE_NAME="inet passwall2"
FWMARK="0x50005732"
FAKE_IP="198.18.0.0/16"
FAKE_IP_6="2001:2::/48"
PROXY_IPV6=0
nft_prerouting_chain=PSW2_NAT

# Test actual ACL rules within minimal prerouting hooks, not full service startup.
# Each phase uses new TCP/UDP flows (NAT decisions are cached by conntrack).
for phase in source destination empty invalid; do
	command nft delete table inet passwall2 2>/dev/null || :
	command nft -f - <<'NFT'
table inet passwall2 {
	set lanlist { type ipv4_addr; }
	chain PSW2_DNS {}
	chain PSW2_NAT {}
	chain PSW2_MANGLE {}
	chain PSW2_MANGLE_V6 {}
	chain nat_output { type nat hook output priority -1; policy accept; }
	chain dstnat {
		type nat hook prerouting priority dstnat - 1; policy accept;
		jump PSW2_DNS
		ip protocol tcp jump PSW2_NAT
	}
	chain mangle_prerouting {
		type filter hook prerouting priority mangle - 1; policy accept;
		jump PSW2_MANGLE
	}
}
NFT
	printf 'ipset:lanlist\n' > "$TMP_ACL_PATH/rule1/source_list"
	case "$phase" in
		source) command nft 'add element inet passwall2 lanlist { 10.0.2.2 }';;
		destination) command nft 'add element inet passwall2 lanlist { 10.0.2.15 }';;
		invalid) printf 'invalid-source\n' > "$TMP_ACL_PATH/rule1/source_list";;
	esac
	# Optional variables and status tests in production shell functions.
	set +eu
	load_acl
	result=$?
	set -eu
	[ "$result" = 0 ]
	[ ! -e /tmp/nft-failed ]
	echo "PW2 READY $phase"
	read -r result
	command nft list table inet passwall2
	nat_rules=$(command nft list chain inet passwall2 PSW2_NAT)
	dns_rules=$(command nft list chain inet passwall2 PSW2_DNS)
	output_rules=$(command nft list chain inet passwall2 nat_output)
	[ "$result" = OK ]
	# Confirm each new flow actually hit (or did not hit) a kernel NAT rule.
	case "$phase" in
		source) packets=3;;
		destination|empty) packets=0;;
		invalid) packets=;;
	esac
	if [ -n "$packets" ]; then
		printf '%s\n' "$nat_rules" | grep -F 'tcp dport 18080' | grep -Fq "counter packets $packets "
		for proto in tcp udp; do
			printf '%s\n' "$dns_rules" | grep -F "$proto dport 53" | grep -Fq "counter packets $packets "
		done
	else
		if printf '%s\n' "$nat_rules" | grep -q 'redirect'; then exit 1; fi
		if printf '%s\n' "$dns_rules" | grep -q 'redirect'; then exit 1; fi
	fi
	if printf '%s\n' "$output_rules" | grep -q 'redirect'; then exit 1; fi
done
echo "PW2 PASS"
trap - EXIT
poweroff -f
