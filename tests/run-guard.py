"""Run from the repo root with a directory containing verified OpenWrt images."""
import hashlib
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile

HASHES = {
    "25.12.7": ("abfb7f4c6d9bd0be7da610ae4eff3918a64c8c4373e9128d653adc27535e8651",
                "e8d544aff217850dfefda7eb653ea2840660d89cccabf36bf7100dc6bb98a487"),
    "24.10.5": ("fb3245bce37575f1fc9cc467909c37c5b12e49bf7993a34cd19893511bccf40e",
                "2453476e27bcc5716e84ece27630c3e494e3d45a4d3240d55b7c3d630d3289c8"),
}


def run(work, images, version):
    prefix = "openwrt-" + version + "-x86-64-"
    archive = images / (prefix + "rootfs.tar.gz")
    kernel = images / (prefix + "generic-kernel.bin")
    for path, digest in zip((archive, kernel), HASHES[version]):
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Digest mismatch: {path}")
    root = work / "root"
    root.mkdir()
    subprocess.run(["tar", "--no-same-owner", "-xzf", archive, "-C", root], check=True)
    guard = pathlib.Path("luci-app-passwall2/root/usr/libexec/passwall2-guard")
    (root / "usr/libexec").mkdir(exist_ok=True)
    shutil.copy(guard, root / "usr/libexec")
    shutil.copy("tests/guard-vm.sh", root)
    (root / "guard-vm.sh").chmod(0o755)
    disk = work / "vm.img"
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", root, disk, "128M"], check=True)
    # Pass a connected pair to QEMU. No host routing, WAN or port forwarding.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        peer = socket.create_connection(listener.getsockname())
        router, _ = listener.accept()
    guests = []
    try:
        for role, link, mac in (("peer", peer, 51), ("router", router, 52)):
            command = [
                "qemu-system-x86_64", "-machine", "q35,accel=tcg", "-m", "256",
                "-nographic", "-vga", "none", "-monitor", "none", "-no-reboot",
                "-kernel", kernel, "-append",
                f"console=ttyS0 root=/dev/vda rw init=/guard-vm.sh panic=1 quiet guard_test={role}",
                "-drive", f"file={disk},format=raw,if=virtio,snapshot=on",
                "-netdev", f"socket,id=l,fd={link.fileno()}",
                "-device", f"virtio-net-pci,netdev=l,mac=52:54:00:12:34:{mac}",
            ]
            with (work / role).open("wb") as log:
                guests.append(subprocess.Popen(command, pass_fds=[link.fileno()],
                              stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT))
        code = guests[-1].wait(timeout=120)
    finally:
        peer.close()
        router.close()
        for guest in guests:
            guest.kill()
            guest.wait()
        output = (work / "router").read_text(errors="replace")
        print(output, flush=True)
    peer_log = (work / "peer").read_text(errors="replace")
    if "PASS_REDIRECT" not in peer_log.splitlines():
        print(peer_log)
        raise RuntimeError("The peer did not receive the intercepted HTTP response")
    if code or "GUARD_PASS" not in output.splitlines():
        raise RuntimeError(f"{version} failed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(pathlib.Path(directory), pathlib.Path(sys.argv[1]), sys.argv[2])
