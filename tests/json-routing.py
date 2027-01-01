"""Run from the repo root. Requires Lua 5.1, dkjson and Xray."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

LUA = os.getenv("LUA", "lua5.1")
XRAY = os.getenv("XRAY", "xray")
SHARE = Path("luci-app-passwall2/root/usr/share/passwall2")
# LuCI is not installed on the host. Syntax is also checked with Python
# and Xray. Run the actual parser and generator, including dkjson typing.
PRELOAD = """
package.loaded['luci.passwall2.json_routing'] =
    dofile('luci-app-passwall2/luasrc/passwall2/json_routing.lua')
package.loaded['luci.jsonc'] = {
    new=function() return {parse=function(_,s)
        return require('dkjson').decode(s) ~= nil
    end} end
}
"""


def check(path):
    subprocess.run([XRAY, "run", "-test", "-c", path], check=True)


def profile(name):
    return {
        "remarks": name,
        "inbounds": [{"protocol": "socks", "tag": "local", "port": 13001}],
        "outbounds": [
            {"protocol": "direct", "tag": "direct"},
            {"protocol": "socks", "tag": "proxy",
             "settings": {"address": "127.0.0.1", "port": 53020}},
        ],
        "routing": {"rules": [{"domain": ["full:example.test"],
                               "outboundTag": "direct"}]},
    }


def run(tmp):
    version = subprocess.check_output([XRAY, "version"], text=True).split()[1]
    subprocess.run([LUA, "tests/json-routing.lua", tmp, version], check=True)
    check(tmp / "outer.json")
    driver = tmp / "driver.lua"
    driver.write_text(PRELOAD + f"dofile('{SHARE}/xray_json.lua')\n")
    source = tmp / "source.json"

    def invoke(doc, action, *args, fail=False):
        source.write_text(json.dumps(doc))
        command = [LUA, driver, action, source, *args]
        proc = subprocess.run(command, capture_output=True, text=True)
        if fail:
            assert proc.returncode != 0 and not proc.stdout
            assert "sensitive" not in proc.stderr
            return
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout)

    doc = profile("sensitive")
    nodes = invoke([doc, profile("second")], "parse", tmp, XRAY)
    assert len(nodes) == 2 and nodes[0]["protocol"] == "_custom"
    assert json.loads(nodes[0]["custom_config"]) == doc
    invoke([doc, doc], "parse", tmp, XRAY, fail=True)
    invoke(dict(doc, inbounds=[]), "parse", tmp, XRAY, fail=True)
    invoke(dict(doc, outbounds=[]), "parse", tmp, XRAY, fail=True)
    for mode in ("original", "first", "only"):
        opts = {"local_socks_port": 13002, "json_routing": mode}
        result = invoke(doc, "generate", json.dumps(opts))
        assert result["inbounds"][0]["port"] == 13002
        assert all(o["streamSettings"]["sockopt"]["mark"] == 255
                   for o in result["outbounds"])
        if mode == "only":
            assert "routing" not in result and result["outbounds"][0]["tag"] == "proxy"
        else:
            assert result["routing"] == doc["routing"]
            assert result["outbounds"][0]["tag"] == "direct"
        path = tmp / (mode + ".json")
        path.write_text(json.dumps(result))
        check(path)
    for field in ("firewall", "multiplex"):
        newer = profile("sensitive")
        newer["outbounds"][0]["settings"] = {field: [{"action": "block"}]}
        invoke(newer, "generate", json.dumps({"local_socks_port": 13002,
               "json_core_version": "26.11.9"}), fail=True)
    doc["outbounds"].append(dict(doc["outbounds"][1], tag="backup"))
    for tag in ("", "direct", "missing"):
        opts["json_outbound"] = tag
        invoke(doc, "generate", json.dumps(opts), fail=True)
    opts["json_outbound"] = "backup"
    selected = invoke(doc, "generate", json.dumps(opts))
    assert selected["outbounds"][0]["tag"] == "backup"
    assert len(selected["outbounds"]) == 3
    print("PASS JSON import, arrays, policy modes, tags and listener marks")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
