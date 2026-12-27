#!/usr/bin/env bash
# Remove Upkeep. Settings and history are kept unless you add --purge.
set -euo pipefail
usage() { echo "Usage: sudo ./uninstall.sh [--purge] [--force]
  --purge  also delete settings, tokens, history and backups of edited compose files
  --force  do not check whether an update is running"; }
purge= force=
for a in "$@"; do
  case "$a" in
    --purge) purge=1 ;;
    --force) force=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 1 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "Run this with sudo"; exit 1; }

# Stopping halfway through an update could leave a container down
if [[ -z $force && -f /var/lib/upkeep/upkeep.db ]] && systemctl is-active --quiet upkeep; then
  busy=$(python3 -I -c 'import sqlite3, sys
db = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True, timeout=10)
print("\n".join(r[0] for r in db.execute("SELECT title FROM jobs WHERE status IN (\"running\", \"queued\", \"rebooting\")")))' \
    /var/lib/upkeep/upkeep.db) || { echo "Could not check whether Upkeep is busy. Add --force to skip this check"; exit 1; }
  [[ -z $busy ]] || { echo "Upkeep is busy: $busy"; echo "Wait until it has finished, or add --force"; exit 1; }
fi
if [[ -n $purge ]]; then
  echo "This permanently deletes /etc/upkeep and /var/lib/upkeep: settings, tokens, history and backups of edited compose files."
  read -r -p "Type yes to continue: " answer || true
  [[ ${answer:-} == yes ]] || { echo "Nothing was removed"; exit 1; }
fi

if [[ -f /etc/systemd/system/upkeep.service ]]; then
  systemctl disable --now --quiet upkeep
fi
rm -rf /opt/upkeep /var/cache/upkeep
rm -f /etc/systemd/system/upkeep.service /etc/needrestart/conf.d/upkeep.conf
systemctl daemon-reload
if [[ -n $purge ]]; then
  rm -rf /etc/upkeep /var/lib/upkeep
  echo "Upkeep and its data are removed."
else
  echo "Upkeep is removed. Settings and history are still in /etc/upkeep and /var/lib/upkeep."
fi
echo "Containers, compose files and packages were not touched. If you set up a Cloudflare tunnel address for Upkeep, remove its route and DNS record first, then its Access application."
