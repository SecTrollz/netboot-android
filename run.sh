#!/data/data/com.termux/files/usr/bin/bash
set -Eeuo pipefail
umask 077
BASE=$(cd "$(dirname "$0")" && pwd -P)
SCRIPT="$BASE/netboot-android.sh"

if ! command -v pkg >/dev/null 2>&1 || [[ ${PREFIX:-} != *com.termux* ]]; then
    echo "Run this launcher from Termux on Android." >&2
    exit 10
fi
if [[ ! -f $SCRIPT || -L $SCRIPT ]]; then
    echo "The main netboot-android.sh script is missing or symlinked; refusing to start." >&2
    exit 30
fi

exec bash "$SCRIPT" "$@"
