#!/usr/bin/env bash
# Requires QEMU, mke2fs, Python 3, a static C compiler and curl. No privileged host networking.
# Optional PW2_OPENWRT_CACHE has the same layout as run-openwrt-regressions.sh.
set -euo pipefail
version=${1:-25.12.7}
repo=$(cd "$(dirname "$0")/.." && pwd)
case "$version" in
	25.12.7) root_hash=abfb7f4c6d9bd0be7da610ae4eff3918a64c8c4373e9128d653adc27535e8651; kernel_hash=e8d544aff217850dfefda7eb653ea2840660d89cccabf36bf7100dc6bb98a487 ;;
	24.10.5) root_hash=fb3245bce37575f1fc9cc467909c37c5b12e49bf7993a34cd19893511bccf40e; kernel_hash=2453476e27bcc5716e84ece27630c3e494e3d45a4d3240d55b7c3d630d3289c8 ;;
	*) echo "Unsupported test release: $version" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base="https://downloads.openwrt.org/releases/$version/targets/x86/64"
download() {
	local name=$1 hash=$2
	if [ -n "${PW2_OPENWRT_CACHE:-}" ] && [ -f "$PW2_OPENWRT_CACHE/$version/$name" ]; then
		cp "$PW2_OPENWRT_CACHE/$version/$name" "$work/$name"
	else
		curl -fLsS --retry 2 --connect-timeout 15 --max-time 180 "$base/$name" -o "$work/$name"
	fi
	echo "$hash  $work/$name" | sha256sum -c -
}
rootfs=openwrt-$version-x86-64-rootfs.tar.gz
kernel=openwrt-$version-x86-64-generic-kernel.bin
download "$rootfs" "$root_hash"
download "$kernel" "$kernel_hash"
mkdir -p "$work/root/work"
tar --no-same-owner --no-same-permissions -xzf "$work/$rootfs" -C "$work/root"
cp -a "$repo/luci-app-passwall2" "$work/root/work/"
install -m 755 "$repo/tests/acl_kernel_guest.sh" "$work/root/vm-test-init"
"${MKE2FS:-mke2fs}" -q -F -t ext4 -d "$work/root" "$work/disk.img" 128M
install -m 755 "$repo/tests/acl_kernel_client.sh" "$work/root/vm-client-init"
"${CC:-cc}" -std=c99 -Wall -Wextra -Werror -O2 -static "$repo/tests/acl_kernel_client.c" -o "$work/root/acl-kernel-client"
"${MKE2FS:-mke2fs}" -q -F -t ext4 -d "$work/root" "$work/client.img" 128M
python3 "$repo/tests/acl_kernel_probe.py" "$work/$kernel" "$work/disk.img" "$work/client.img" "$version"
