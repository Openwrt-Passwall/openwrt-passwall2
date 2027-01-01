#!/bin/sh
# Keep the restrictive mask local to this process.
umask 077
case "$1" in
	init|reset) config=/etc/config/passwall2 ;;
	server) config=/etc/config/passwall2_server ;;
	*) exit 1 ;;
esac

# Do not change permissions through a symlink or on a non-regular file.
[ ! -L "$config" ] || exit 1
if [ -e "$config" ]; then
	[ -f "$config" ] && chmod 600 "$config" || exit 1
elif [ "$1" = server ]; then
	exit 0
fi

if [ "$1" = reset ] || { [ "$1" = init ] && [ ! -s "$config" ]; }; then
	# Stage on the same filesystem so a failed copy cannot truncate the live file.
	tmp=$(mktemp "${config%/*}/.passwall2.XXXXXX") || exit 1
	trap 'rm -f "$tmp"' EXIT
	cp /usr/share/passwall2/0_default_config "$tmp" || exit 1
	[ -s "$tmp" ] && chmod 600 "$tmp" || exit 1
	mv -f "$tmp" "$config" || exit 1
	trap - EXIT
fi
