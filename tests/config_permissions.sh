#!/bin/sh
set -eu
mode_of() { LC_ALL=C ls -ld "$1" | cut -c1-10; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=luci-app-passwall2/root
mkdir -p "$tmp/etc/config" "$tmp/usr/share/passwall2"
cp "$root/usr/share/passwall2/0_default_config" "$tmp/usr/share/passwall2/"
sed "s|/etc/config/|$tmp/etc/config/|g; s|/usr/share/|$tmp/usr/share/|g" \
	"$root/usr/share/passwall2/config_permissions.sh" > "$tmp/setup"
client=$tmp/etc/config/passwall2
server=${client}_server
umask 000
for mode in init server; do
	if [ "$mode" = init ]; then file=$client; else file=$server; fi
	sh "$tmp/setup" "$mode"
	if [ "$mode" = init ]; then
		cmp "$file" "$root/usr/share/passwall2/0_default_config"
		[ "$(mode_of "$file")" = -rw------- ]
	else
		[ ! -e "$file" ]
	fi
	echo existing > "$file"
	chmod 644 "$file"
	sh "$tmp/setup" "$mode"
	sh "$tmp/setup" "$mode"
	[ "$(cat "$file")" = existing ]
	[ "$(mode_of "$file")" = -rw------- ]
done
chmod 644 "$client"
sh "$tmp/setup" reset
cmp "$client" "$root/usr/share/passwall2/0_default_config"
[ "$(mode_of "$client")" = -rw------- ]
: > "$client"
sh "$tmp/setup" init
cmp "$client" "$root/usr/share/passwall2/0_default_config"
rm "$client"
ln -s "$server" "$client"
chmod 644 "$server"
if sh "$tmp/setup" reset; then exit 1; fi
[ "$(mode_of "$server")" = -rw-r--r-- ]
[ "$(cat "$server")" = existing ]
echo "Configuration permission checks passed"
rm "$client"
echo preserved > "$client"
: > "$tmp/usr/share/passwall2/0_default_config"
if sh "$tmp/setup" reset; then exit 1; fi
[ "$(cat "$client")" = preserved ]
[ "$(mode_of "$client")" = -rw------- ]
[ -z "$(find "$tmp/etc/config" -name '.passwall2.*')" ]
rm "$client"
mkdir "$client"
if sh "$tmp/setup" init; then exit 1; fi
if sh "$tmp/setup" unknown; then exit 1; fi
echo "Failed reset, cleanup and invalid target checks passed"
