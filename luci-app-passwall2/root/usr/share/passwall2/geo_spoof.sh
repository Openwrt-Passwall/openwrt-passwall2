#!/bin/sh
# Copyright (C) 2026 Openwrt-Passwall Organization
# Geo-Spoofing: IP-synced location + forced local time (failure-guard + rollback)

. /usr/share/passwall2/utils.sh

# Kept outside $TMP_PATH: app.sh stop wipes $TMP_PATH, which would orphan the loop.
GEO_STATE_DIR="/tmp/passwall2_geo"
GEO_PID_FILE="${GEO_STATE_DIR}/loop.pid"
GEO_LASTGOOD_FILE="${GEO_STATE_DIR}/last_good.json"
GEO_BACKUP_FILE="/etc/passwall2_geo_backup"
GEO_LOCATION_FILE="/tmp/passwall2_location.json"

geo_get() { config_n_get @global_geo[0] "$1" "$2"; }
geo_log() { log 0 "[GeoSpoof] $*"; }
geo_dbg() { [ "$(geo_get debug 0)" = "1" ] && log 0 "[GeoSpoof][dbg] $*"; }

umask 077
[ ! -L "$GEO_STATE_DIR" ] && mkdir -p "$GEO_STATE_DIR" && chmod 700 "$GEO_STATE_DIR" || exit 1

geo_var_get() { cat "${GEO_STATE_DIR}/var_$1" 2>/dev/null; }
geo_var_set() { if [ -n "$2" ]; then echo "$2" > "${GEO_STATE_DIR}/var_$1"; else rm -f "${GEO_STATE_DIR}/var_$1"; fi; }

# ---------------------------------------------------------------- validation
is_number() {
	case "$1" in ""|*[!0-9.-]*) return 1 ;; esac
	printf '%s\n' "$1" | grep -Eq '^-?(0|[1-9][0-9]*)(\.[0-9]+)?$'
}
valid_lat() { is_number "$1" && awk -v v="$1" 'BEGIN{exit !(v>=-90  && v<=90 )}'; }
valid_lon() { is_number "$1" && awk -v v="$1" 'BEGIN{exit !(v>=-180 && v<=180)}'; }
valid_cc() { case "$1" in [A-Za-z][A-Za-z]) return 0 ;; *) return 1 ;; esac; }
valid_zone() {
	case "$1" in
		""|*[!A-Za-z0-9_/+-]*) return 1 ;;
		*..*|/*|*/) return 1 ;;
	esac
	[ "${#1}" -le 64 ] || return 1
	case "$1" in */*|UTC) return 0 ;; *) return 1 ;; esac
}

# ------------------------------------------------------- IANA -> POSIX TZ
geo_builtin_tz() {
	case "$1" in
		UTC|Etc/UTC) echo "UTC0" ;;
		Europe/London) echo "GMT0BST,M3.5.0/1,M10.5.0" ;;
		Europe/Berlin|Europe/Paris|Europe/Amsterdam|Europe/Madrid|Europe/Rome|Europe/Brussels|Europe/Vienna|Europe/Warsaw|Europe/Stockholm|Europe/Zurich|Europe/Prague|Europe/Budapest|Europe/Belgrade|Europe/Oslo|Europe/Copenhagen) echo "CET-1CEST,M3.5.0,M10.5.0/3" ;;
		Europe/Athens|Europe/Helsinki|Europe/Bucharest|Europe/Kiev|Europe/Kyiv|Europe/Riga|Europe/Sofia|Europe/Vilnius|Europe/Tallinn) echo "EET-2EEST,M3.5.0/3,M10.5.0/4" ;;
		Europe/Moscow) echo "MSK-3" ;;
		Europe/Istanbul) echo "<+03>-3" ;;
		Asia/Tehran) echo "<+0330>-3:30" ;;
		Asia/Dubai|Asia/Muscat|Asia/Baku|Asia/Tbilisi) echo "<+04>-4" ;;
		Asia/Karachi) echo "PKT-5" ;;
		Asia/Kolkata|Asia/Calcutta) echo "IST-5:30" ;;
		Asia/Almaty) echo "<+05>-5" ;;
		Asia/Dhaka) echo "<+06>-6" ;;
		Asia/Bangkok|Asia/Ho_Chi_Minh|Asia/Jakarta) echo "<+07>-7" ;;
		Asia/Shanghai|Asia/Hong_Kong|Asia/Singapore|Asia/Taipei|Asia/Kuala_Lumpur|Asia/Manila) echo "<+08>-8" ;;
		Asia/Tokyo|Asia/Seoul) echo "JST-9" ;;
		Australia/Sydney|Australia/Melbourne) echo "AEST-10AEDT,M10.1.0,M4.1.0/3" ;;
		Australia/Brisbane) echo "AEST-10" ;;
		Pacific/Auckland) echo "NZST-12NZDT,M9.5.0,M4.1.0/3" ;;
		America/New_York|America/Toronto) echo "EST5EDT,M3.2.0,M11.1.0" ;;
		America/Chicago|America/Winnipeg) echo "CST6CDT,M3.2.0,M11.1.0" ;;
		America/Denver|America/Edmonton) echo "MST7MDT,M3.2.0,M11.1.0" ;;
		America/Phoenix) echo "MST7" ;;
		America/Los_Angeles|America/Vancouver) echo "PST8PDT,M3.2.0,M11.1.0" ;;
		America/Sao_Paulo|America/Argentina/Buenos_Aires) echo "<-03>3" ;;
		America/Mexico_City) echo "CST6" ;;
		America/Bogota|America/Lima) echo "<-05>5" ;;
		Africa/Lagos|Africa/Algiers) echo "WAT-1" ;;
		Africa/Cairo) echo "EET-2EEST,M4.5.5/0,M10.5.4/24" ;;
		Africa/Johannesburg) echo "SAST-2" ;;
		*) echo "" ;;
	esac
}

iana_to_posix() {
	local zone="$1" tz="" safe
	safe=$(echo "$zone" | tr ' ' '_')
	if command -v ubus >/dev/null 2>&1; then
		tz=$(ubus call luci getTimezones 2>/dev/null | jsonfilter -e "@[\"${zone}\"].tzstring" 2>/dev/null)
	fi
	[ -z "$tz" ] && tz=$(geo_builtin_tz "$zone")
	[ -z "$tz" ] && [ -f "/usr/share/zoneinfo/${safe}" ] && tz="__ZONEINFO__"
	echo "$tz"
}

# --------------------------------------------------------- backup / restore
geo_backup_tz() {
	[ -s "$GEO_BACKUP_FILE" ] && return 0
	local z t
	z=$(uci -q get system.@system[0].zonename)
	t=$(uci -q get system.@system[0].timezone)
	# Preserve the old format but never evaluate UCI values as shell code.
	case "$z$t" in *"
"*) return 1 ;; esac
	local tmp
	tmp=$(mktemp "${GEO_BACKUP_FILE}.XXXXXX") || return 1
	printf "O_ZONENAME='%s'\nO_TIMEZONE='%s'\n" "$z" "$t" > "$tmp" &&
		mv -f "$tmp" "$GEO_BACKUP_FILE" || { rm -f "$tmp"; return 1; }
	geo_log "$(i18n "Saved original timezone: %s" "${z:-UTC}")"
}

geo_restore_tz() {
	[ -f "$GEO_BACKUP_FILE" ] || return 0
	local applied current
	applied=$(geo_var_get geo_applied_zone)
	current=$(uci -q get system.@system[0].zonename)
	local O_ZONENAME O_TIMEZONE
	{
		IFS= read -r O_ZONENAME && IFS= read -r O_TIMEZONE || return 1
	} < "$GEO_BACKUP_FILE"
	case "$O_ZONENAME" in "O_ZONENAME='"*"'") O_ZONENAME=${O_ZONENAME#*=}; O_ZONENAME=${O_ZONENAME#?}; O_ZONENAME=${O_ZONENAME%?} ;; *) return 1 ;; esac
	case "$O_TIMEZONE" in "O_TIMEZONE='"*"'") O_TIMEZONE=${O_TIMEZONE#*=}; O_TIMEZONE=${O_TIMEZONE#?}; O_TIMEZONE=${O_TIMEZONE%?} ;; *) return 1 ;; esac
	case "$O_ZONENAME" in /*|*..*) return 1 ;; esac
	# A failed commit or reload can already expose the original zone. Retry restoration.
	if [ "$(geo_get force_override 1)" != "1" ] && [ -n "$applied" ] &&
		[ "$current" != "$applied" ] && [ "$current" != "${O_ZONENAME:-UTC}" ]; then
		# A manual change supersedes the saved timezone.
		rm -f "$GEO_BACKUP_FILE"
		geo_var_set geo_applied_zone ""
		return 0
	fi
	uci -q set system.@system[0].zonename="${O_ZONENAME:-UTC}" &&
		uci -q set system.@system[0].timezone="${O_TIMEZONE:-UTC0}" &&
		uci -q commit system || return 1
	local safe
	safe=$(echo "${O_ZONENAME:-UTC}" | tr ' ' '_')
	if [ -f "/usr/share/zoneinfo/${safe}" ]; then
		ln -sf "/usr/share/zoneinfo/${safe}" /tmp/localtime
	else
		rm -f /tmp/localtime
	fi
	echo "${O_TIMEZONE:-UTC0}" > /tmp/TZ
	/etc/init.d/system reload >/dev/null 2>&1 || return 1
	hwclock -u --systz >/dev/null 2>&1
	rm -f "$GEO_BACKUP_FILE" "$GEO_LOCATION_FILE"
	geo_var_set geo_applied_zone ""
	geo_log "$(i18n "Restored original timezone: %s" "${O_ZONENAME:-UTC}")"
}

# ------------------------------------- transactional timezone apply/rollback
geo_apply_tz() {
	local zone="$1" tz safe
	valid_zone "$zone" || { geo_log "$(i18n "Rejected invalid timezone id.")"; return 1; }
	tz=$(iana_to_posix "$zone")
	[ -z "$tz" ] && { geo_log "$(i18n "No POSIX TZ mapping for %s, skipped." "$zone")"; return 1; }

	local cur_zone force applied
	cur_zone=$(uci -q get system.@system[0].zonename)
	force=$(geo_get force_override 1)
	applied=$(geo_var_get geo_applied_zone)
	if [ "$force" != "1" ]; then
		[ "$cur_zone" = "$zone" ] && return 0
		[ -n "$applied" ] && [ "$cur_zone" != "$applied" ] && return 0
	fi
	[ "$applied" = "$zone" ] && [ "$cur_zone" = "$zone" ] && return 0

	geo_backup_tz || return 1
	safe=$(echo "$zone" | tr ' ' '_')

	local snap_zone snap_tzs snap_localtime="" snap_TZ=""
	snap_zone=$(uci -q get system.@system[0].zonename)
	snap_tzs=$(uci -q get system.@system[0].timezone)
	[ -L /tmp/localtime ] && snap_localtime=$(readlink /tmp/localtime)
	[ -f /tmp/TZ ] && snap_TZ=$(cat /tmp/TZ)

	_geo_rollback() {
		uci -q set system.@system[0].zonename="$snap_zone"
		uci -q set system.@system[0].timezone="$snap_tzs"
		uci -q commit system
		if [ -n "$snap_localtime" ]; then ln -sf "$snap_localtime" /tmp/localtime; else rm -f /tmp/localtime; fi
		if [ -n "$snap_TZ" ]; then echo "$snap_TZ" > /tmp/TZ; else rm -f /tmp/TZ; fi
		/etc/init.d/system reload >/dev/null 2>&1
		geo_log "$(i18n "Timezone transaction failed, rolled back to %s." "${snap_zone:-UTC}")"
	}

	uci -q set system.@system[0].zonename="$zone" || { _geo_rollback; return 1; }
	if [ "$tz" != "__ZONEINFO__" ]; then
		uci -q set system.@system[0].timezone="$tz" || { _geo_rollback; return 1; }
	fi
	uci -q commit system || { _geo_rollback; return 1; }

	if [ -f "/usr/share/zoneinfo/${safe}" ]; then
		ln -sf "/usr/share/zoneinfo/${safe}" /tmp/localtime
		if [ "$tz" = "__ZONEINFO__" ]; then rm -f /tmp/TZ; else echo "$tz" > /tmp/TZ; fi
	else
		echo "$tz" > /tmp/TZ
		rm -f /tmp/localtime
	fi
	/etc/init.d/system reload >/dev/null 2>&1 || { _geo_rollback; return 1; }

	[ "$(uci -q get system.@system[0].zonename)" = "$zone" ] || { _geo_rollback; return 1; }

	hwclock -u --systz >/dev/null 2>&1
	[ "$(geo_get ntp_sync 0)" = "1" ] && /etc/init.d/sysntpd restart >/dev/null 2>&1

	geo_var_set geo_applied_zone "$zone"
	geo_log "$(i18n "Timezone forced to %s (%s)" "$zone" "$tz")"
	return 0
}

# --------------------------------------------------------------- detection
geo_socks_port() {
	local p
	p=$(geo_get socks_port)
	[ -z "$p" ] && p=$(config_n_get @global[0] node_socks_port 1070)
	echo "$p"
}

geo_detect() {
	local api use_proxy port
	api=$(geo_get geo_api "https://ipwho.is/")
	use_proxy=$(geo_get use_proxy 1)
	port=$(geo_socks_port)
	case "$api" in https://*|http://*) ;; *) return 1 ;; esac
	set -- -fsS -m 15 -A Mozilla/5.0 -H Accept:application/json
	if [ "$use_proxy" = "1" ]; then
		case "$port" in ""|*[!0-9]*) return 1 ;; esac
		[ "$port" -gt 0 ] && [ "$port" -le 65535 ] || return 1
		set -- "$@" --noproxy "" -x "socks5h://127.0.0.1:$port"
	fi
	[ "$(geo_get allow_insecure 0)" = "1" ] && set -- "$@" -k
	curl "$@" -- "$api" 2>/dev/null
}

geo_parse() {
	local resp="$1" zone lat lon cc ip
	zone=$(printf '%s' "$resp" | jsonfilter -e '@.timezone.id' 2>/dev/null)
	[ -z "$zone" ] && zone=$(printf '%s' "$resp" | jsonfilter -e '@.timezone' 2>/dev/null)
	lat=$(printf '%s' "$resp" | jsonfilter -e '@.latitude' 2>/dev/null)
	[ -z "$lat" ] && lat=$(printf '%s' "$resp" | jsonfilter -e '@.lat' 2>/dev/null)
	lon=$(printf '%s' "$resp" | jsonfilter -e '@.longitude' 2>/dev/null)
	[ -z "$lon" ] && lon=$(printf '%s' "$resp" | jsonfilter -e '@.lon' 2>/dev/null)
	cc=$(printf '%s' "$resp" | jsonfilter -e '@.country_code' 2>/dev/null)
	[ -z "$cc" ] && cc=$(printf '%s' "$resp" | jsonfilter -e '@.countryCode' 2>/dev/null)
	ip=$(printf '%s' "$resp" | jsonfilter -e '@.ip' 2>/dev/null)
	[ -z "$ip" ] && ip=$(printf '%s' "$resp" | jsonfilter -e '@.query' 2>/dev/null)
	case "$zone$lat$lon$cc$ip" in *"|"*|*"
"*) return 1 ;; esac
	printf '%s|%s|%s|%s|%s\n' "$zone" "$lat" "$lon" "$cc" "$ip"
}

geo_write_location() {
	local zone="$1" lat="$2" lon="$3" cc="$4" ip="$5" ipout="$5"
	[ "$(geo_get store_ip 0)" = "1" ] || ipout=""
	case "$ipout" in *[!0-9a-fA-F.:]*) ipout="" ;; esac
	local tmp
	tmp=$(mktemp "${GEO_LOCATION_FILE}.XXXXXX") || return 1
	cat > "$tmp" <<EOF
{"ip":"${ipout}","country_code":"${cc}","timezone":"${zone}","latitude":${lat},"longitude":${lon},"updated":$(date +%s)}
EOF
	[ "$?" = 0 ] && mv -f "$tmp" "$GEO_LOCATION_FILE" || { rm -f "$tmp"; return 1; }
	cp -f "$GEO_LOCATION_FILE" "$GEO_LASTGOOD_FILE" 2>/dev/null
	geo_var_set geo_current_zone "${zone}"
	geo_var_set geo_current_latlon "${lat},${lon}"
}

# --------------------------------------------------------- failure-guard
geo_fail() {
	local reason="$1" threshold fails kept
	threshold=$(geo_get fail_threshold 3)
	fails=$(geo_var_get geo_fail_count); fails=${fails:-0}
	fails=$((fails + 1))
	geo_var_set geo_fail_count "$fails"
	kept=$(geo_var_get geo_applied_zone)
	[ -z "$kept" ] && kept=$(uci -q get system.@system[0].zonename)
	if [ "$fails" -ge "$threshold" ]; then
		geo_log "$(i18n "Geo detection failed %s times (%s), keeping last known: %s" "$fails" "$reason" "${kept:-UTC}")"
	else
		geo_dbg "detect failed ($reason), count=${fails}/${threshold}, keeping ${kept:-UTC}"
	fi
	return 1
}

geo_run_once() {
	local resp parsed zone lat lon cc ip ok
	resp=$(geo_detect) || { geo_fail "request failed"; return 1; }
	[ -z "$resp" ] && { geo_fail "no response"; return 1; }
	ok=$(printf '%s' "$resp" | jsonfilter -e '@.success' 2>/dev/null)
	[ "$ok" = "false" ] && { geo_fail "api error"; return 1; }

	parsed=$(geo_parse "$resp") || { geo_fail "invalid fields"; return 1; }
	IFS='|' read -r zone lat lon cc ip <<EOF
$parsed
EOF

	valid_zone "$zone" || { geo_fail "bad zone"; return 1; }
	valid_lat  "$lat"  || { geo_fail "bad lat";  return 1; }
	valid_lon  "$lon"  || { geo_fail "bad lon";  return 1; }
	valid_cc   "$cc"   || cc=""

	if [ "$(geo_get sync_timezone 1)" = "1" ]; then
		geo_apply_tz "$zone" || { geo_fail "timezone update"; return 1; }
	fi
	geo_write_location "$zone" "$lat" "$lon" "$cc" "$ip" || { geo_fail "location write"; return 1; }
	geo_var_set geo_fail_count 0

	if [ "$(geo_get store_ip 0)" = "1" ]; then
		geo_log "$(i18n "Exit %s -> %s (%s,%s) %s" "$ip" "$zone" "$lat" "$lon" "$cc")"
	else
		geo_log "$(i18n "Exit -> %s (%s) applied." "$zone" "${cc:-??}")"
	fi
	return 0
}

# ---------------------------------------------------------------- lifecycle
geo_loop() {
	local interval
	interval=$(geo_get update_interval 600)
	case "$interval" in ""|*[!0-9]*) interval=600 ;; esac
	sleep 8
	while [ "$(geo_get enabled 0)" = "1" ]; do
		geo_run_once
		[ "${interval:-0}" -le 0 ] && break
		sleep "$interval"
	done
	rm -f "$GEO_PID_FILE"
}

geo_kill_loop() {
	local pid
	[ -f "$GEO_PID_FILE" ] && {
		pid=$(cat "$GEO_PID_FILE")
		case "$pid" in
			""|*[!0-9]*) ;;
			*) if [ "$pid" -gt 1 ] && tr '\000' '\n' < "/proc/$pid/cmdline" 2>/dev/null | grep -Fxq "$0"; then
				kill "$pid" 2>/dev/null
			fi ;;
		esac
	}
	rm -f "$GEO_PID_FILE"
}

case "$1" in
	start)
		geo_kill_loop
		if [ "$(geo_get enabled 0)" != "1" ]; then
			# Disabled (possibly just now): undo a previously applied timezone.
			if [ "$(geo_get restore_on_stop 1)" = "1" ]; then geo_restore_tz || exit 1; fi
			rm -f "$GEO_LOCATION_FILE" "$GEO_LASTGOOD_FILE"
			exit 0
		fi
		if [ "$(geo_get sync_timezone 1)" != "1" ] && [ "$(geo_get restore_on_stop 1)" = "1" ]; then
			geo_restore_tz || exit 1
		fi
		if [ "$(geo_get store_ip 0)" != "1" ]; then
			if grep -q '"ip":"[^"]' "$GEO_LOCATION_FILE" "$GEO_LASTGOOD_FILE" 2>/dev/null; then
				rm -f "$GEO_LOCATION_FILE" "$GEO_LASTGOOD_FILE"
			fi
		fi
		geo_var_set geo_fail_count 0
		"$0" worker </dev/null >/dev/null 2>&1 &
		echo $! > "$GEO_PID_FILE"
		;;
	worker)
		geo_loop
		;;
	pause)
		geo_kill_loop
		;;
	once)
		geo_run_once
		;;
	stop)
		geo_kill_loop
		if [ "$(geo_get restore_on_stop 1)" = "1" ]; then geo_restore_tz || exit 1; fi
		rm -f "$GEO_LOCATION_FILE" "$GEO_LASTGOOD_FILE"
		;;
	status)
		cat "$GEO_LOCATION_FILE" 2>/dev/null || echo "{}"
		;;
	*)
		echo "Usage: $0 {start|once|stop|status}"
		;;
esac
