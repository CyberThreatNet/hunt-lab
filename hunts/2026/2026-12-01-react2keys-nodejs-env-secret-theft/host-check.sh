#!/usr/bin/env bash
# Read-only host checks for the React2Keys SSH foothold indicator published by
# CloudSEK. Defensive only. Does not modify the system. Exit 1 if a hit is found.
# Source: https://www.cloudsek.com/blog/react2keys-react2shell-ai-powered-credential-theft
set -euo pipefail
COMMENT='bluelocale-foothold'
KEYBLOB='AAAAC3NzaC1lZDI1NTE5AAAAINiNfAw552VRo+E3mBu/MHaVsRDcN0BMGuVCjgIyHbb3'
found=0

scan_file() {
  local f="$1"
  if [ ! -r "$f" ]; then
    return 0
  fi
  if grep -Fqs -- "$COMMENT" "$f" || grep -Fqs -- "$KEYBLOB" "$f"; then
    echo "HIT: $f"
    found=1
  else
    echo "ok: $f"
  fi
}

scan_file "${HOME}/.ssh/authorized_keys"
if [ -r /root/.ssh/authorized_keys ]; then
  scan_file /root/.ssh/authorized_keys
fi
if [ -d /home ]; then
  for f in /home/*/.ssh/authorized_keys; do
    [ -e "$f" ] || continue
    scan_file "$f"
  done
fi

exit "$found"
