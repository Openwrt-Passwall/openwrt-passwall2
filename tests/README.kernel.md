# OpenWrt ACL kernel regression

Run from the repository root on x86-64 Linux, with QEMU system x86,
e2fsprogs (mke2fs), Python 3, a static C compiler and curl installed:

```sh
tests/run-openwrt-kernel-regressions.sh 25.12.7
tests/run-openwrt-kernel-regressions.sh 24.10.5
```

The runner verifies the SHA-256 digests of the official OpenWrt x86/64
kernel and rootfs, creates disposable disk images, and boots two VMs
under TCG. The VMs communicate over a private QEMU socket bound to host
loopback, without host firewall changes, a WAN connection, KVM or root.
A cache can be supplied as `PW2_OPENWRT_CACHE/<release>/<official-file-name>`
through the existing `PW2_OPENWRT_CACHE` environment variable.

The server executes the production nftables `load_acl` rule builder
with ACL-only configuration and minimal prerouting hooks. Distinct local
HTTP and dnsmasq listeners provide observable direct and redirect
responses. Each scenario exercises three independent TCP flows, three
TCP DNS queries and three UDP DNS queries, and checks kernel NAT counters:

- Source IP belongs to the nftables set: redirected TCP and DNS.
- Only destination IP belongs to the set: direct TCP and DNS.
- Empty set: direct TCP and DNS.
- Invalid source token: no wildcard redirect.

There are 36 real traffic flows per release. The test also verifies no
router-wide output redirect is installed. It exits nonzero on any failed
probe, unexpected kernel rule failure, release mismatch, or VM timeout.

This is an isolated IPv4 nftables/REDIRECT and DNS integration regression,
not a complete Passwall2 service or proxy-core end-to-end test. Actual
TPROXY forwarding, legacy iptables, IPv6 traffic, hardware routing,
and external Xray/sing-box connectivity are not covered by this VM test.
The existing ACL generation, startup/DNS, and firewall command regression
suites cover additional configuration paths independently.
