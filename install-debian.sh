#!/bin/bash
set -Eeuo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
STATE=/mnt/netboot-state
KEYS="$STATE/keys"
PUBLIC="$STATE/public"
case "${1:-}" in
 dependencies)
    apt-get update
    apt-get install -y ca-certificates openssl gnupg curl git wget python3 xorriso p7zip-full unzip build-essential binutils gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu liblzma-dev libssl-dev libelf-dev zlib1g-dev perl pkg-config
    for cmd in openssl gpg python3 gcc make; do
        command -v "$cmd" >/dev/null
    done
    ;;
 identity)
    install -d -m 700 "$KEYS" "$KEYS/gnupg" "$PUBLIC"
    if [ ! -s "$KEYS/local.key" ]; then
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$KEYS/local.key"
    fi
    chmod 600 "$KEYS/local.key"
    openssl pkey -in "$KEYS/local.key" -check -noout
    openssl pkey -in "$KEYS/local.key" -pubout -out "$KEYS/local.pub"
    openssl req -new -x509 -key "$KEYS/local.key" -days 365 -sha256 -subj '/CN=Netboot Local' -out "$KEYS/local.crt"
    PIN=$(openssl x509 -in "$KEYS/local.crt" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
    python3 - "$PIN" "$PUBLIC/pins.json" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[2]).write_text(json.dumps({'local':'sha256//'+sys.argv[1], 'scope':'local identity only'}, indent=2))
PY
    if ! gpg --homedir "$KEYS/gnupg" --list-secret-keys netboot@localhost >/dev/null 2>&1; then
        gpg --homedir "$KEYS/gnupg" --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Netboot Local <netboot@localhost>' rsa3072 sign 1y
    fi
    gpg --homedir "$KEYS/gnupg" --armor --export netboot@localhost > "$PUBLIC/local-gpg.pub"
    cp "$KEYS/local.crt" "$PUBLIC/local.crt"
    ;;
 *) exit 2 ;;
esac
