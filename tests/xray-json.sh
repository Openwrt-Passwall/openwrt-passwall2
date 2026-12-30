#!/bin/sh
# Run from the repository root with Lua 5.1, luci.jsonc, dkjson and Xray.
# Use --roundtrip-only to check JSON preservation without an Xray binary.
set -eu
core=xray
case "${1:-}" in
	--roundtrip-only) core=true ;;
	"") ;;
	*) echo "usage: $0 [--roundtrip-only]" >&2; exit 2 ;;
esac
helper=luci-app-passwall2/root/usr/share/passwall2/xray_json.lua
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
profile='{"remarks":"test","inbounds":[{"protocol":"socks","tag":"s"}],"outbounds":[{"protocol":"freedom","tag":"direct","settings":{},"streamSettings":null}],"routing":{"rules":[{"type":"field","inboundTag":["s","s-http"],"outboundTag":"direct"}]},"metadata":{"empty":{},"list":[],"value":null,"items":[1,null]},"extra":[{"n":3},[],null,1234567890123456]}'
printf '%s\n' "$profile" > "$dir/input.json"
lua "$helper" generate "$dir/input.json" '{"local_socks_port":1080,"local_http_port":8080}' > "$dir/output.json"
if [ "$core" = xray ]; then
	xray run -test -format json -config "$dir/output.json"
fi
lua "$helper" parse "$dir/input.json" "$dir" "$core" > "$dir/nodes.json"
lua - "$dir/output.json" "$dir/nodes.json" <<'LUA'
local json = require "dkjson"
local function read(path)
	local f = assert(io.open(path))
	local data = assert(json.decode(f:read("*a"), 1, json.null))
	f:close()
	return data
end
-- A plain luci.jsonc.parse/stringify round trip turns {} into [] and
-- loses both the null member and the final null array element.
local function check_metadata(profile)
	local m = profile.metadata
	assert(json.encode(m.empty) == "{}")
	assert(json.encode(m.list) == "[]")
	assert(m.value == json.null)
	assert(#m.items == 2 and m.items[1] == 1 and m.items[2] == json.null)
end
local config = read(arg[1])
check_metadata(config)
assert(config.outbounds[1].streamSettings.sockopt.mark == 255)
assert(#config.routing.rules[1].inboundTag == 2)
assert(config.inbounds[2].tag == "s-http")
assert(json.encode(config.inbounds[2].settings) == "{}")
assert(config.extra[1].n == 3 and json.encode(config.extra[2]) == "[]")
assert(config.extra[3] == json.null and config.extra[4] == 1234567890123456)
local original = assert(json.decode(read(arg[2])[1].custom_config, 1, json.null))
check_metadata(original)
assert(#original.inbounds == 1 and original.outbounds[1].streamSettings == json.null)
assert(original.extra[1].n == 3)
LUA

if lua "$helper" generate "$dir/input.json" '{"local_socks_port":1080,"local_socks_username":"user"}' > "$dir/result" 2> "$dir/error"; then
	echo "incomplete credentials accepted" >&2
	exit 1
fi
test ! -s "$dir/result"

reject() {
	printf '%s\n' "$1" > "$dir/input.json"
	if lua "$helper" parse "$dir/input.json" "$dir" "$core" > "$dir/result" 2> "$dir/error"; then
		echo "unexpected successful import" >&2
		exit 1
	fi
	test ! -s "$dir/result"
	if grep -q 'private-name' "$dir/error"; then exit 1; fi
}
reject "[$profile,$profile]"
reject '{"remarks":"private-name" "inbounds":[{"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}'
reject '{"remarks":"private-name","inbounds":[{"protocol":"socks"}],"outbounds":[{"protocol":"freedom","streamSettings":[]}]}'
if [ "$core" = xray ]; then
	reject "[$profile,{\"remarks\":\"private-name\",\"inbounds\":[{\"protocol\":\"socks\"}],\"outbounds\":[{\"protocol\":\"invalid\"}]}]"
	echo "Xray JSON tests passed"
else
	echo "JSON round-trip tests passed (Xray validation skipped)"
fi
