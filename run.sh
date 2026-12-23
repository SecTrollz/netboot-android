#!/data/data/com.termux/files/usr/bin/bash
set -Eeuo pipefail
umask 077
BASE=$(cd "$(dirname "$0")" && pwd)
STATE="$HOME/.local/share/netboot-android"
STAGE=preflight
trap 'echo "[FAIL] $STAGE line $LINENO" >&2' ERR
stage() {
    STAGE="$1"
    echo "[START] $STAGE"
}
pass() {
    echo "[PASS] $STAGE"
}
command -v pkg >/dev/null
test -f "$BASE/install-debian.sh"
test -f "$BASE/backend.py"
mkdir -p "$STATE/public"
chmod 700 "$STATE"
pass

stage '1/6 PRoot and Debian'
pkg update -y
pkg install -y proot proot-distro
if ! proot-distro login debian -- true; then
    proot-distro install debian
fi
proot-distro login debian -- true
pass

stage '2/6 Dependencies'
pkg install -y openssl-tool gnupg python curl
inside() {
    proot-distro login debian \
        --bind "$BASE:/mnt/netboot-source" \
        --bind "$STATE:/mnt/netboot-state" \
        -- "$@"
}
inside bash /mnt/netboot-source/install-debian.sh dependencies
pass

stage '3/6 Local identity'
inside bash /mnt/netboot-source/install-debian.sh identity
test -s "$STATE/public/pins.json"
pass

stage '4/6 Local asset inventory'
# Inventory existing assets; no network bootloader is built or executed.
python - "$STATE" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1]) / 'public'
assets = []
for f in sorted(p.glob('*')):
    if f.is_file() and not f.is_symlink():
        with f.open('rb') as stream:
            assets.append({'name': f.name, 'sha256': hashlib.file_digest(stream, 'sha256').hexdigest()})
(p / 'assets.json').write_text(json.dumps(assets, indent=2))
PY
pass

stage '5/6 Local HTTP configuration'
python - "$STATE" <<'PY'
import json, pathlib, socket, sys
p = pathlib.Path(sys.argv[1])
for port in (8080, 8000, 8888, 18080):
    try:
        with socket.socket() as s:
            s.bind(('127.0.0.1', port))
        break
    except OSError:
        continue
else:
    raise SystemExit('No available local port')
url = f'http://127.0.0.1:{port}'
(p / 'boot.env').write_text(f'NETBOOT_HOST=127.0.0.1\nNETBOOT_PORT={port}\nNETBOOT_URL={url}\n')
(p / 'public/network.json').write_text(json.dumps({'http_host':'127.0.0.1','http_port':port,'backend_url':url,'dhcp_enabled':False,'tftp_enabled':False,'boot_ready':False}, indent=2))
PY
pass

stage '6/6 Local HTTP backend'
inside python3 /mnt/netboot-source/backend.py
pass
