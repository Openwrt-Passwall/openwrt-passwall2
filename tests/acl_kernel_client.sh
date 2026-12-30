#!/bin/sh
set -eu
[ "$$" = 1 ] || exit 1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
grep -qw pw2_acl_test=1 /proc/cmdline || exit 1
mount -t sysfs sysfs /sys
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.2/24 dev eth0
echo "PW2 CLIENT READY"
while read -r phase; do
	[ "$phase" != STOP ] || break
	/acl-kernel-client "$phase" || { echo "PW2 CLIENT FAIL"; poweroff -f; }
done
poweroff -f
