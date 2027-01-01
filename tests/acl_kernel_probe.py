#!/usr/bin/env python3
"""Orchestrate two isolated OpenWrt VMs connected by a local QEMU socket."""
import os
import queue
import socket
import subprocess
import sys
import threading
import time


class VM:
    def __init__(self, kernel, disk, network, init):
        qemu = os.environ.get("QEMU", "qemu-system-x86_64")
        cmd = [
            qemu, "-machine", "q35,accel=tcg", "-m", "256", "-smp", "1",
            "-nographic", "-vga", "none", "-monitor", "none", "-no-reboot",
            "-kernel", kernel, "-append",
            f"console=ttyS0 root=/dev/vda rw rootwait init={init} panic=1 pw2_acl_test=1",
            "-drive", f"file={disk},format=raw,if=virtio",
            "-netdev", network, "-device", f"virtio-net-pci,netdev=lan,mac=52:54:00:12:34:{'56' if init == '/vm-test-init' else '57'}",
        ]
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        self.lines = queue.Queue()
        threading.Thread(target=self.reader, daemon=True).start()

    def reader(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def wait_for(self, prefix, seconds=60):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            line = self.lines.get(timeout=max(0.1, deadline - time.monotonic()))
            if line is None:
                raise RuntimeError(f"VM stopped before {prefix}")
            print(line, end="", flush=True)
            if line.startswith(("PW2 FAIL", "PW2 CLIENT FAIL")):
                raise RuntimeError(line.strip())
            if line.startswith(prefix):
                return line.strip()
        raise RuntimeError(f"VM deadline exceeded: {prefix}")

    def send(self, command):
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()


def main():
    kernel, disk, client_disk, version = sys.argv[1:]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = VM(kernel, disk, f"socket,id=lan,listen=127.0.0.1:{port}", "/vm-test-init")
    client = None
    try:
        release = server.wait_for("PW2 RELEASE ")
        if release.split()[2] != version:
            raise RuntimeError(f"Unexpected release: {release}")
        client = VM(kernel, client_disk, f"socket,id=lan,connect=127.0.0.1:{port}", "/vm-client-init")
        client.wait_for("PW2 CLIENT READY")
        for phase in ("source", "destination", "empty", "invalid"):
            if server.wait_for("PW2 READY ") != f"PW2 READY {phase}":
                raise RuntimeError(f"Unexpected server phase: {phase}")
            client.send(phase)
            if client.wait_for("PW2 CLIENT PASS ") != f"PW2 CLIENT PASS {phase}":
                raise RuntimeError(f"Unexpected client phase: {phase}")
            server.send("OK")
            print(f"PASS {phase}: TCP, DNS/TCP, DNS/UDP (3 flows each)", flush=True)
        server.wait_for("PW2 PASS")
        client.send("STOP")
        if server.proc.wait(timeout=10) != 0 or client.proc.wait(timeout=10) != 0:
            raise RuntimeError("VM poweroff failed")
        print(f"PASS: OpenWrt {version}, 36 actual traffic flows", flush=True)
    finally:
        if client:
            client.close()
        server.close()


if __name__ == "__main__":
    main()
