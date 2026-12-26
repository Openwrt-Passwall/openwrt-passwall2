#!/bin/sh
# Usage: sh tests/xray-json.sh [path-to-xray]
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
core=${1:-$(command -v xray)}
src=luci-app-passwall2/root/usr/share/passwall2/xray_json.uc
cat > "$d/profile" <<'JSON'
{"remarks":"Test","inbounds":[{"protocol":"socks","tag":"in"}],"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"mark":512}}}]}
JSON
ucode "$src" parse "$d/profile" "$d" "$core" > "$d/nodes"
grep -q '"_custom"' "$d/nodes"
ucode "$src" generate "$d/profile" '{"local_socks_port":"10808","local_http_port":"10809"}' > "$d/config.json"
grep -Eq '"mark": *255' "$d/config.json"
grep -q '"http"' "$d/config.json"
"$core" run -test -format json -config "$d/config.json"
for port in '' bad 123abc 0 65536 10809; do
	if ucode "$src" generate "$d/profile" "{\"local_socks_port\":\"$port\",\"local_http_port\":10809}" 2>/dev/null; then exit 1; fi
done
printf '[%s,%s]' "$(cat "$d/profile")" "$(cat "$d/profile")" > "$d/duplicates"
if ucode "$src" parse "$d/duplicates" "$d" "$core" > "$d/nodes" 2>/dev/null; then exit 1; fi
[ ! -s "$d/nodes" ]
if ucode "$src" parse "$d/profile" "$d" /bin/false > "$d/nodes" 2>/dev/null; then exit 1; fi
[ ! -s "$d/nodes" ]
echo "Xray JSON checks passed"
