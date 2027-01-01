#!/usr/bin/env bash
# Execute tests in a verified official x86/64 OpenWrt userspace (not a VM).
# No host firewall, network interfaces or router configuration are modified.
set -euo pipefail

version=${1:-25.12.7}
repo=$(cd "$(dirname "$0")/.." && pwd)
case "$version" in
	25.12.7) root_hash=abfb7f4c6d9bd0be7da610ae4eff3918a64c8c4373e9128d653adc27535e8651 ;;
	24.10.5) root_hash=fb3245bce37575f1fc9cc467909c37c5b12e49bf7993a34cd19893511bccf40e ;;
	*) echo "Unsupported test release: $version" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir "$root"
base=https://downloads.openwrt.org/releases/$version
cache=${PW2_OPENWRT_CACHE:-}

download() {
	local url=$1 destination=$2 name
	name=${url##*/}
	if [ -n "$cache" ] && [ -f "$cache/$version/$name" ]; then
		cp "$cache/$version/$name" "$destination"
	else
		curl --fail --silent --show-error --location --retry 2 --connect-timeout 15 --max-time 180 "$url" -o "$destination"
	fi
}
in_root() {
	if [ "$(id -u)" -eq 0 ]; then
		chroot "$root" "$@"
	elif command -v sudo >/dev/null && sudo -n true 2>/dev/null; then
		sudo -n chroot "$root" "$@"
	else
		unshare -Ur chroot "$root" "$@"
	fi
}

download "$base/targets/x86/64/openwrt-$version-x86-64-rootfs.tar.gz" "$work/rootfs.tar.gz"
echo "$root_hash  $work/rootfs.tar.gz" | sha256sum -c -
tar --no-same-owner --no-same-permissions -xzf "$work/rootfs.tar.gz" -C "$root"

if [ "$version" = 25.12.7 ]; then
	# APK packages are authenticated via the official signed repository index,
	# not by disabling APK signature checks for individual local files.
	mkdir -p "$root/tmp/pw2-apks"
	for file in packages.adb liblua5.1.5-5.1.5-r11.apk lua-5.1.5-r11.apk luac-5.1.5-r11.apk; do
		download "$base/packages/x86_64/base/$file" "$root/tmp/pw2-apks/$file"
	done
	printf '%s\n' '/tmp/pw2-apks/packages.adb' > "$root/tmp/pw2-apks/repositories"
	in_root /bin/ash -c '
		set -e
		apk verify /tmp/pw2-apks/packages.adb
		apk --repositories-file /tmp/pw2-apks/repositories --no-network --no-scripts add lua luac
	'
else
	# Pinned package digests from the official 24.10.5 base package index.
	while read -r hash file; do
		download "$base/packages/x86_64/base/$file" "$work/$file"
		echo "$hash  $work/$file" | sha256sum -c -
		tar -xOzf "$work/$file" ./data.tar.gz | tar --no-same-owner --no-same-permissions -xzf - -C "$root"
	done <<'PACKAGES'
53875655f43c24dc00fe3f94a1a9e15294be48b80ee32d9fd5d6cddc65b01a70 liblua5.1.5_5.1.5-r11_x86_64.ipk
164795e16b225d71e776a5aa584f6b3af239a0012724da63de58dd808f6a3165 lua_5.1.5-r11_x86_64.ipk
5e8ddb7d37af8aef86517f8ec69d2893c73e8fbfae08ce6004ea757a039bc149 luac_5.1.5-r11_x86_64.ipk
PACKAGES
fi

mkdir -p "$root/work"
cp -a "$repo/luci-app-passwall2" "$repo/tests" "$root/work/"
in_root /bin/ash -c '
	set -e
	. /etc/openwrt_release
	echo "=== OpenWrt $DISTRIB_RELEASE ==="
	[ "$DISTRIB_RELEASE" = "$1" ]
	cd /work
	lua -v
	lua tests/acl_regression.lua
	/bin/ash tests/acl_startup_regression.sh
	/bin/ash tests/acl_firewall_regression.sh
	count=0
	for file in $(find luci-app-passwall2 tests -name "*.lua"); do
		luac -p "$file"
		count=$((count+1))
	done
	echo "PASS: $count Lua syntax checks"
	find luci-app-passwall2 tests -type f | while read -r file; do
		[ "$(head -c 2 "$file")" = "#!" ] || continue
		head -1 "$file" | grep -q "sh" || continue
		/bin/ash -n "$file" || exit 1
	done
	echo "PASS: OpenWrt ash syntax checks"
' sh "$version"
