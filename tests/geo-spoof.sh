#!/bin/sh
# Exercise the real helpers with isolated files and a simulated UCI backend.
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
src=luci-app-passwall2/root/usr/share/passwall2/geo_spoof.sh
sed -e '/^\. \/usr\/share/d' -e '/^case "\$1" in$/,$d' \
	-e "s|/tmp/|$d/|g;s|/etc/passwall2_geo_backup|$d/backup|g" \
	-e 's|/etc/init.d/system reload|reload_system|g;s|/etc/init.d/sysntpd|true|g' "$src" > "$d/helpers"
log() { :; }
i18n() { printf '%s' "$1"; }
hwclock() { :; }
reload_system() { return 0; }
config_n_get() { printf '%s' "${3:-}"; }
uci() {
	case "$2" in
		get) cat "$d/${3##*.}" ;;
		set) key=${3%%=*}; printf '%s' "${3#*=}" > "$d/${key##*.}" ;;
		commit) return "${failure:-0}" ;;
		*) return 1 ;;
	esac
}
. "$d/helpers"
valid_lat -90 && valid_lon 180 && valid_cc IR || exit 1
for value in 91 01 '1|2' '2
3'; do if valid_lat "$value"; then exit 1; fi; done
if valid_zone '../etc'; then exit 1; fi
printf UTC > "$d/zonename"
printf UTC0 > "$d/timezone"
geo_apply_tz Asia/Tehran || exit 1
[ "$(cat "$d/zonename")" = Asia/Tehran ]
config_n_get() {
	case "$2" in force_override) echo 0 ;; *) printf '%s' "${3:-}" ;; esac
}
failure=1
if geo_restore_tz; then exit 1; fi
[ -s "$d/backup" ]
failure=0
reload_system() { return 1; }
if geo_restore_tz; then exit 1; fi
[ -s "$d/backup" ]
reload_system() { return 0; }
geo_restore_tz
[ "$(cat "$d/zonename")" = UTC ] && [ ! -e "$d/backup" ] || exit 1
geo_write_location UTC 10 20 IR 192.0.2.1
if grep -q '192.0.2.1' "$GEO_LOCATION_FILE"; then exit 1; fi
[ -s "$GEO_LASTGOOD_FILE" ]
geo_apply_tz Asia/Tehran || exit 1
printf Europe/Paris > "$d/zonename"
geo_restore_tz
[ "$(cat "$d/zonename")" = Europe/Paris ]
# Location failures must not clear the last valid file.
geo_detect() { return 1; }
if geo_run_once; then exit 1; fi
cmp "$GEO_LOCATION_FILE" "$GEO_LASTGOOD_FILE"
echo "Geo checks passed"

# The disabled restart path bypasses the regular stop function during updates.
sed -n '/^restart() {$/,/^}$/p; /^restart_locked() {$/,/^}$/p; /^start_with_geo() {$/,/^}$/p' luci-app-passwall2/root/etc/init.d/passwall2 > "$d/restart"
. "$d/restart"
set_lock() { :; }
all_disabled() { return 0; }
unset_lock() { echo unlock >> "$d/events"; }
geo_hook() { echo "geo $1" >> "$d/events"; }
mock_app() { echo "app $1" >> "$d/events"; return 7; }
APP_FILE=mock_app
status=0
restart restart "" || status=$?
[ "$status" = 7 ]
printf 'app stop\ngeo stop\nunlock\n' | cmp - "$d/events"
echo "Disabled restart cleanup passed"

# A failed update must leave the prior core running. Exercise the background
# path with a real rename, a failed rename and a simulated startup failure.
set +u
all_disabled() { return 1; }
lua() { return 0; }
LOCK_PATH=$d
CONFIG=passwall2
mock_app() {
	echo "app $1" >> "$d/events"
	if [ "$1" = start ]; then return "$start_result"; fi
	return 0
}
for mode in success failed_move failed_start; do
	: > "$d/events"
	echo old > "$d/core"
	start_result=0
	hook=start
	expected=0
	if [ "$mode" = failed_move ]; then expected=1; else echo new > "$d/new"; fi
	if [ "$mode" = failed_start ]; then start_result=1; hook=stop; fi
	rc=0
	restart_locked "" "$d/new" "$d/core" 2>/dev/null || rc=$?
	wait
	[ "$rc" = "$expected" ]
	if [ "$expected" = 0 ]; then grep -qx new "$d/core"; else grep -qx old "$d/core"; fi
	printf 'app stop\ngeo pause\napp start\ngeo %s\nunlock\n' "$hook" | cmp - "$d/events"
done
echo "Core update lifecycle passed"
