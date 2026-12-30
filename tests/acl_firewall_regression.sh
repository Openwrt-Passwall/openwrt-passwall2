#!/usr/bin/env bash
# Run from repository root. Actual firewall rule builders, captured commands
# only: no kernel firewall, network interface, ipset or daemon modifications.
set -e
base=luci-app-passwall2/root/usr/share/passwall2
nft_script=${1:-$base/nftables.sh}
ipt_script=${2:-$base/iptables.sh}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TRACE=$work/trace

extract() {
	local file=$1 name=$2
	sed -n "/^${name}() {$/,/^}$/p" "$file"
}
fail() { printf '%s\n' "$*" >&2; exit 1; }
log() { :; }
log_i18n() { :; }
i18n() { printf '%s' "$1"; }
acl_node() { :; }
gen_shunt_list() { :; }
add_shunt_t_rule() { :; }
get_cache_var() {
	case "$1" in ACL_acl_default_dns_port) echo 2003;; esac
	return 0
}
jsonfilter() { printf 'rule1\nacl_default\n'; }
nft() { printf '%s\n' "$*" >> "$TRACE"; }
ipt_record() { printf '%s\n' "$*" >> "$TRACE"; }
ipset() { return 0; }

TMP_ACL_PATH=$work
mkdir "$work/rule1" "$work/acl_default"
cat > "$work/acl_default/var" <<'VAR'
flag="acl_default"
remarks="Default"
local_proxy="0"
client_proxy="0"
VAR
printf 'any\n' > "$work/acl_default/source_list"
cat > "$work/rule1/var" <<'VAR'
flag="rule1"
remarks="Shared"
local_proxy="0"
client_proxy="1"
node="main"
node_remarks="Main"
use="acl_default"
redir_port="2001"
tcp_redir_ports="80,443"
udp_redir_ports="443"
VAR
eval "$(extract "$base/utils.sh" has_1_65535)"
NFTABLE_NAME="inet passwall2"
FWMARK="0x50005732"
FAKE_IP="198.18.0.0/16"
FAKE_IP_6="2001:2::/48"
PROXY_IPV6=1
nft_prerouting_chain=PSW2_NAT
ipt_n="ipt_record -t nat"
ipt_m="ipt_record -t mangle"
ip6t_n="ipt_record -6 -t nat"
ip6t_m="ipt_record -6 -t mangle"
# OpenWrt scripts intentionally use optional unset variables and nonzero
# status tests; do not enable errexit within their function bodies.
cases=0
for backend in nft ipt; do
	if [ "$backend" = nft ]; then
		for fn in factor REDIRECT load_acl; do eval "$(extract "$nft_script" "$fn")"; done
	else
		for fn in factor REDIRECT comment add_port_rules load_acl; do eval "$(extract "$ipt_script" "$fn")"; done
	fi
	for mode in redirect tproxy; do
		is_tproxy=""
		nft_prerouting_chain=PSW2_NAT
		if [ "$mode" = tproxy ]; then
			is_tproxy=1
			nft_prerouting_chain=PSW2_MANGLE
		fi
		for PROXY_IPV6 in 0 1; do
			for source in 'ipset:lanlist' 'ip:192.0.2.10' 'iprange:192.0.2.1-192.0.2.5' 'mac:00:11:22:33:44:55'; do
				: > "$TRACE"
				printf '%s\n' "$source" > "$work/rule1/source_list"
				load_acl || fail "$backend failed to generate ACL rules"
				if [ "$backend" = nft ]; then
					case "$source" in
						ipset:*) expected='ip saddr @lanlist';;
						ip:*) expected='ip saddr {192.0.2.10}';;
						iprange:*) expected='ip saddr {192.0.2.1-192.0.2.5}';;
						mac:*) expected='ether saddr {00:11:22:33:44:55}';;
					esac
					if grep -Fq 'ip daddr @lanlist' "$TRACE"; then fail "ACL source set treated as destination"; fi
					grep -F 'PSW2_DNS' "$TRACE" | grep -F "$expected" | grep -Fq 'redirect to :2003' || fail "DNS source match missing"
					if [ "$mode" = tproxy ]; then
						grep -F 'PSW2_MANGLE ip protocol tcp' "$TRACE" | grep -F "$expected" | grep -Fq 'tproxy ip to :2001' || fail "TCP TPROXY source match missing"
					else
						grep -F 'PSW2_NAT' "$TRACE" | grep -F "$expected" | grep -Fq 'redirect to :2001' || fail "TCP redirect source match missing"
					fi
					grep -F 'PSW2_MANGLE' "$TRACE" | grep -F "$expected" | grep -Fq 'tproxy ip to :2001' || fail "UDP source match missing"
				else
					case "$source" in
						ipset:*) expected='--match-set lanlist src';;
						ip:*) expected='-s 192.0.2.10';;
						iprange:*) expected='--src-range 192.0.2.1-192.0.2.5';;
						mac:*) expected='--mac-source 00:11:22:33:44:55';;
					esac
					grep -F 'PSW2_DNS' "$TRACE" | grep -F -- "$expected" | grep -Fq -- '--to-ports 2003' || fail "DNS source match missing"
					if [ "$mode" = tproxy ]; then
						grep -F -- '-t mangle -A PSW2 ' "$TRACE" | grep -F -- "$expected" | grep -F -- '-p tcp' | grep -Fq -- '--on-port 2001' || fail "TCP TPROXY source match missing"
					else
						grep -F -- '-t nat -A PSW2 ' "$TRACE" | grep -F -- "$expected" | grep -Fq -- '--to-ports 2001' || fail "TCP redirect source match missing"
					fi
					grep -F -- '-t mangle -A PSW2 ' "$TRACE" | grep -F -- "$expected" | grep -Fq -- '--on-port 2001' || fail "UDP source match missing"
				fi
				if grep -Eq 'PSW2_OUTPUT|nat_output| -[AI] OUTPUT' "$TRACE"; then fail "ACL-only configuration generated global OUTPUT rules"; fi
				cases=$((cases + 1))
			done
		done
	done
done
echo "PASS: $cases firewall command-generation scenarios"
