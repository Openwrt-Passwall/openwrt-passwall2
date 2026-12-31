#!/bin/sh
# PID 1 only, inside disposable QEMU guests with a private Ethernet link.
set -e
[ "$$" = 1 ] || exit 1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
grep -q 'guard_test=' /proc/cmdline || exit 1
trap 'echo GUARD_FAILED; poweroff -f' EXIT
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/.uci /var/lock /var/run
[ -c /dev/null ] || mknod /dev/null c 1 3
mknod /dev/urandom c 1 9
mknod /dev/random c 1 8
kmodloader
ip link set lo up
ip link set eth0 up
id=1
if grep -q guard_test=peer /proc/cmdline; then id=2; fi
ip addr add 192.0.2.$id/24 dev eth0
ip -6 addr add 2001:db8::$id/64 dev eth0
sleep 3
if [ "$id" = 2 ]; then
	ip route add 198.51.100.0/24 via 192.0.2.1
	ip -6 route add 2001:db8:1::/64 via 2001:db8::1
	echo OK > /tmp/index.html
	dnsmasq -k -C /dev/null --no-resolv --no-hosts --address=/guard.invalid/192.0.2.77 --user=root --group=root &
	uhttpd -f -p 0.0.0.0:8080 -p 0.0.0.0:8081 -h /tmp &
	(
		while ! wget -T 2 -qO- http://198.51.100.1:8082/ 2>/dev/null | grep -q INTERCEPTED; do sleep 1; done
		echo; echo PASS_REDIRECT
	) &
	while true; do
		ping -c 1 -W 1 198.51.100.1 >/dev/null 2>&1 || :
		ping6 -c 1 -W 1 2001:db8:1::1 >/dev/null 2>&1 || :
	done
fi
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
ip route add 198.51.100.0/24 via 192.0.2.2
ip -6 route add 2001:db8:1::/64 via 2001:db8::2
guard=/usr/libexec/passwall2-guard
cat >/etc/config/passwall2 <<'CFG'
config global
	option kill_switch '0'
	list guard_lan 'br-lan'
	list guard_endpoint 'tcp/192.0.2.2/8080'
	list guard_endpoint 'udp/2001:db8::2/443'
CFG
nft add table inet passwall2
nft add table inet fw4
"$guard"
ping -c 1 -W 2 192.0.2.2
ping6 -c 1 -W 2 2001:db8::2
wget -T 3 -qO- http://192.0.2.2:8081/ | grep -q OK
nslookup guard.invalid 192.0.2.2 | grep -q 192.0.2.77
uci set 'passwall2.@global[0].kill_switch=1'
"$guard"
if nslookup guard.invalid 192.0.2.2 | grep -q 192.0.2.77; then exit 1; fi
echo PASS_DNS
blocked() {
	if ping -c 1 -W 1 192.0.2.2; then exit 1; fi
	if ping6 -c 1 -W 1 2001:db8::2; then exit 1; fi
	ping -c 1 -W 1 127.0.0.1
	wget -T 3 -qO- http://192.0.2.2:8080/ | grep -q OK
	if wget -T 2 -qO- http://192.0.2.2:8081/; then exit 1; fi
	nft list chain inet pw2_guard transit | grep -Eq 'packets [1-9]'
	nft list chain inet pw2_guard local_out | grep -Eq 'packets [1-9][0-9]* bytes [0-9]+ drop'
}
blocked
echo PASS_ENABLED
reject_update() {
	if "$guard"; then exit 1; fi
	nft list table inet pw2_guard >/dev/null
	if nft list chain inet pw2_guard local_out | grep -q 'oifname "eth0"'; then exit 1; fi
}
uci delete 'passwall2.@global[0].kill_switch'
reject_update
uci set 'passwall2.@global[0].kill_switch=1'
uci set 'passwall2.@global[0].guard_lan=br-lan eth0'
reject_update
uci revert passwall2
uci set 'passwall2.@global[0].kill_switch=1'
uci add_list 'passwall2.@global[0].guard_lan=br-lan eth0'
reject_update
uci revert passwall2
uci set 'passwall2.@global[0].kill_switch=1'
uci set 'passwall2.@global[0].guard_endpoint=tcp/192.0.2.2/8080 tcp/192.0.2.2/8081'
reject_update
uci revert passwall2
uci set 'passwall2.@global[0].kill_switch=1'
blocked
echo PASS_MALFORMED
nft delete table inet passwall2
nft delete table inet fw4
nft add table inet fw4
blocked
echo PASS_STOP_RELOAD
uci add_list 'passwall2.@global[0].guard_endpoint=tcp/192.0.2.2/65536'
if "$guard"; then exit 1; fi
blocked
echo PASS_INVALID
uci revert passwall2
uci set 'passwall2.@global[0].kill_switch=1'
uci add_list 'passwall2.@global[0].guard_lan=eth0'
"$guard"
"$guard"
ping -c 1 -W 2 192.0.2.2
ping6 -c 1 -W 2 2001:db8::2
nslookup guard.invalid 192.0.2.2 | grep -q 192.0.2.77
echo PASS_MANAGEMENT
# Intercept a real peer request locally, then withdraw the redirect.
echo INTERCEPTED > /tmp/index.html
uhttpd -f -p 0.0.0.0:8083 -h /tmp &
nft 'add table inet passwall2'
nft 'add chain inet passwall2 dstnat { type nat hook prerouting priority dstnat; }'
nft 'add rule inet passwall2 dstnat tcp dport 8082 counter redirect to :8083'
sleep 6
nft list chain inet passwall2 dstnat | grep -Eq 'packets [1-9]'
nft delete table inet passwall2
nft list chain inet pw2_guard transit | grep -Eq 'packets [1-9]'
uci set 'passwall2.@global[0].kill_switch=0'
"$guard"
"$guard"
if nft list table inet pw2_guard 2>/dev/null; then exit 1; fi
nft list table inet fw4
wget -T 3 -qO- http://192.0.2.2:8081/ | grep -q OK
uci set 'passwall2.@global[0].kill_switch=1'
uci set 'passwall2.@global[0].guard_lan=br-lan'
uci add_list 'passwall2.@global[0].guard_endpoint=udp/192.0.2.2/53'
"$guard"
nslookup guard.invalid 192.0.2.2 | grep -q 192.0.2.77
if wget -T 2 -qO- http://192.0.2.2:8081/; then exit 1; fi
echo PASS_EXACT_UDP
uci set 'passwall2.@global[0].guard_endpoint=tcp/192.0.2.999/443'
if "$guard"; then exit 1; fi
nslookup guard.invalid 192.0.2.2 | grep -q 192.0.2.77
echo PASS_ROLLBACK
echo GUARD_PASS
trap - EXIT
poweroff -f
