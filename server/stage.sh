#!/bin/bash
# Stage a new WireGuard or AmneziaWG interface, never replace an existing one.
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 2 ]] || { echo 'sudo stage.sh wg|awg /absolute/path/client-independent-server.conf'; exit 2; }
case "$1" in
 wg) dir=/etc/wireguard; nic=djalka-wg;;
 awg) dir=/etc/amnezia/amneziawg; nic=djalka-awg;;
 *) exit 2;;
esac
[[ -f $2 ]] || exit 2
if ip link show "$nic" &>/dev/null; then exit 1; fi
backup=$(mktemp -d /root/djalka-backup.XXXXXXXX)
if [[ -d $dir ]]; then cp -a "$dir" "$backup/"; else mkdir -m700 -p "$dir"; fi
echo "Backup $backup"
file="$dir/$nic.conf"
[[ ! -e $file && ! -L $file ]]
"$1-quick" strip "$2" >/dev/null
(set -C; cat "$2" > "$file")
echo "Review routes, hooks, firewall and ListenPort. Start manually: $1-quick up $file"
