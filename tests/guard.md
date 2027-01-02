# Strict Kill Switch for nftables

This opt-in policy is intended for a dedicated transparent proxy router.
It blocks **all routed forwarding**, including inter-VLAN routing, inbound
port forwards and ACL/shunt direct paths. A locally intercepted packet is
delivered to a router listener without traversing FORWARD. Router OUTPUT
allows loopback, trusted LAN devices, DHCP clients, limited IPv6 neighbor
discovery and explicit TCP/UDP address and port tuples. Other router
traffic, including direct DNS, NTP, package updates and outbound tunnel
bootstrap, is blocked. Other firewall chains can still deny these packets.

## Before enabling

Use a local wired management connection and have serial or failsafe access.
Disable software and hardware flow offloading, restart the firewall and
terminate offloaded sessions first. Do not use accelerated forwarding,
alternate network namespaces, or WAN and LAN on the same trusted device.
The policy does not isolate layer-2 traffic. Every process on the router
can use allowed destinations. A direct route inside the proxy to an
allowed tuple is indistinguishable from transport traffic.

In Basic Settings → Kill Switch enter the exact Linux device for every
trusted LAN (for example `br-lan`). An incorrect device can lock you out.
Use numeric node addresses and keep TLS SNI and Host names in the node
profile. List each required transport separately, for example
`tcp/192.0.2.1/443` or `udp/2001:db8::1/443`. These documentation addresses
must be replaced. No implicit DNS exceptions or node discovery are used.
An empty list permits no external proxy transport. Changes to node addresses
require corresponding changes to the list.

The independent init service starts at priority 18 before normal network
startup. It registers procd reload triggers for passwall2 and firewall.
There is no polling process. Confirm startup is enabled and inspect the
actual rules after Save & Apply, before connecting clients.

```sh
/etc/init.d/passwall2-guard enabled
/etc/init.d/passwall2-guard reload
nft list table inet pw2_guard
```

A first activation installs a restrictive baseline before adding exceptions.
An invalid update keeps the prior table. Use one device or transport per
UCI list entry. Only an explicit `kill_switch=0` removes the active table.
Removing the option cannot restore protection after a reboot. PassWall2 stop/restart does not
remove it. A full ruleset flush, firewall service stop that flushes all
tables, missing kernel support or failed initial installation can leave the
router unprotected. Reapply and check the table before reconnecting clients.
Disable the option before removing the package. For local emergency recovery
the following deliberately restores ordinary routing.

```sh
uci set 'passwall2.@global[0].kill_switch=0'
uci commit passwall2
/etc/init.d/passwall2-guard reload
```

## Isolated test

Install QEMU system x86, Python 3, tar and e2fsprogs on Linux. Download
the official x86/64 rootfs.tar.gz and generic-kernel.bin for both releases
from https://downloads.openwrt.org/releases/ into one directory, keeping
their full original filenames. The runner checks pinned hashes and starts
two disposable guests with no WAN, host forwarding or host firewall changes.

```sh
python3 tests/run-guard.py /path/to/images 25.12.7
python3 tests/run-guard.py /path/to/images 24.10.5
```

The test uses real UCI, nftables, HTTP and DNS endpoints with a minimal
guest init. It simulates proxy rule removal and fw4 table recreation.
It does not launch full procd, LuCI, Xray or sing-box.

Run `lua5.1 tests/guard-luci.lua` separately to test the LuCI offload
validator with a simulated UCI cursor. This checks software and hardware
flags, including boolean aliases, and verifies that disabling remains possible.
