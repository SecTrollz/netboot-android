#!/usr/bin/env bash
# =============================================================================
#  netboot-android.sh
#  Verified PXE boot of Linux ISOs and WIM-based Windows Setup media
#  from a supported Linux host or a rooted Android/Termux device.
# =============================================================================
#
#  WHAT IT DOES
#    The phone (or Linux host) becomes a PXE boot server on your network. A PC
#    set to network boot receives iPXE over TFTP, and iPXE pulls a live Linux
#    kernel, initrd, and root image over HTTP from the phone.
#
#  CHAIN OF TRUST (every link is checked by this script)
#    1. Vendor signing keys. Fingerprints are embedded below. Each key is
#       fetched from at least two independent sources, and the signing key or
#       subkey must be present on at least two of them.
#    2. Vendor signatures. An ISO is accepted only after a signature from the
#       embedded vendor key verifies (signed checksum list or ISO signature).
#    3. TLS pinning. Metadata hosts are pinned by public key (SPKI). Pins are
#       refreshed from Certificate Transparency logs, and the key a server
#       presents must appear in CT. A key that is not in CT means interception.
#    4. Local attestation identity. A GPG key (signs reports and this script's
#       hash) and an X.509 code-signing CA (signs boot files) are generated on
#       this device.
#    5. iPXE is built from source at a pinned commit with the local CA embedded.
#       Its built-in script refuses to run boot.ipxe, the kernel, or any initrd
#       unless the signature verifies against that CA.
#    6. Windows wimboot is fixed to upstream v2.9.0 and its SHA-256 is checked
#       before the binary is copied into the served boot tree.
#    7. Integrity gate. Every served file is re-hashed against the manifest
#       before the servers start.
#    8. Signed attestation reports tie all of the above together and can be
#       re-verified at any time.
#
#  LIMITS
#    - For current Windows 11 x64, the script reads Microsoft's language-specific
#      SHA-256 table over TLS pinned against Certificate Transparency. The
#      checksum page is not itself a digitally signed manifest. The digest
#      proves the ISO matches Microsoft's published value; it does not prove
#      that the ISO has no vulnerabilities or that Windows is risk-free.
#    - Automated Windows downloads use Microsoft's web link service. If it
#      refuses a request, the script stops and explains how to download from
#      Microsoft's page and verify locally. Older Windows releases need a
#      SHA-256 from an independent trusted Microsoft source.
#    - Windows wimboot starts Windows Setup/WinPE. The verified ISO is also
#      exposed as an HTTP byte-range file; installing Windows still depends on
#      the target machine's storage/network drivers and setup source handling.
#    - The large root image that the initrd downloads after boot (the Ubuntu
#      ISO, the Debian or Parrot squashfs, the Fedora squashfs) is not
#      signature-checked on the client. Arch and SystemRescue verify theirs
#      with checksum=y.
#    - Self-verification is tamper evidence. Someone who can edit this script
#      can also edit the check. Compare the `fingerprints` output against a copy
#      kept on another device for real assurance.
#    - Embedded pins and vendor data were collected on 2026-10-08. Run
#      `pins refresh` on your own device before first use.
# =============================================================================
set -euo pipefail
umask 022

SCRIPT_VERSION="2026.10.14-windows-ms-verified"
RELEASE_TIME=""   # upload time (UTC epoch) set by release-stamp; must equal the upstream commit time

# =============================================================================
# Platform detection
# =============================================================================
IS_TERMUX=0; [[ ${PREFIX:-} == *com.termux* ]] && IS_TERMUX=1
IS_PROOT=0
if [[ -n ${PROOT_TMP_DIR:-}${PROOT_L2S_DIR:-} ]] || grep -q '^TracerPid:[[:space:]]*[1-9]' /proc/self/status 2>/dev/null; then IS_PROOT=1; fi
IS_ANDROID=0; [[ -e /system/build.prop || -n ${ANDROID_ROOT:-} ]] && IS_ANDROID=1
HOST_ARCH=$(uname -m)
SELF=$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")

# Select persistent, writable storage from this host's normal data locations.
# Rank usable candidates by free space; never default to emulated/shared storage
# that commonly cannot hold large ISO files or provide the required link support.
default_netboot_root() {
  local home=${HOME:-} xdg uid=${EUID:-$(id -u)} candidate probe fs avail best="" best_avail=-1
  local -a candidates=()
  xdg=${XDG_DATA_HOME:-${home:+$home/.local/share}}
  [[ $xdg == /* ]] || xdg=${home:+$home/.local/share}
  if [[ ${PREFIX:-} == *com.termux* ]]; then
    candidates=("${PREFIX}/var/lib/netboot-android")
    [[ -n $home ]] && candidates+=("$home/.local/share/netboot-android" "$home/netboot-android")
  elif (( IS_ANDROID )); then
    [[ -n $home ]] && candidates+=("$home/.local/share/netboot-android" "$home/netboot-android")
    candidates+=("/data/local/netboot-android")
  else
    [[ -n $xdg ]] && candidates+=("$xdg/netboot-android")
    [[ -n $home ]] && candidates+=("$home/.local/share/netboot-android")
    [[ -n $xdg || -n $home ]] || candidates+=("/var/tmp/netboot-android-$uid")
  fi
  for candidate in "${candidates[@]}"; do
    [[ $candidate == /* ]] || continue
    probe=$candidate
    while [[ ! -e $probe && $probe != / ]]; do
      probe=${probe%/*}; [[ -n $probe ]] || probe=/
    done
    [[ -d $probe && -w $probe && -x $probe ]] || continue
    fs=$(stat -f -c %T "$probe" 2>/dev/null || true)
    case "$fs" in vfat|msdos|msdosfs|exfat) continue ;; esac
    avail=$(df -Pk "$probe" 2>/dev/null | awk 'END { if (NR > 1) print $4 }')
    [[ $avail =~ ^[0-9]+$ ]] || avail=0
    avail=$((avail / 1024))
    if (( avail > best_avail )); then best=$candidate; best_avail=$avail; fi
  done
  # Keep the preferred platform path as the diagnostic fallback; guard_root
  # reports a clear error if no parent is actually writable.
  if [[ -n $best ]]; then printf '%s' "$best"
  elif [[ ${PREFIX:-} == *com.termux* ]]; then printf '%s' "${PREFIX}/var/lib/netboot-android"
  elif (( IS_ANDROID )); then printf '%s' "/data/local/netboot-android"
  elif [[ -n $xdg ]]; then printf '%s' "$xdg/netboot-android"
  elif [[ -n $home ]]; then printf '%s' "$home/.local/share/netboot-android"
  else printf '/var/tmp/netboot-android-%s' "$uid"
  fi
}

find_bin() {
  local name=$1 c
  for c in "$(command -v "$name" 2>/dev/null || true)" \
           "${PREFIX:-/nonexistent}/bin/$name" "/usr/sbin/$name" "/sbin/$name" "/usr/bin/$name"; do
    if [[ -n $c && -x $c ]]; then printf '%s' "$c"; return 0; fi
  done
  return 1
}

DNSMASQ="${DNSMASQ:-$(find_bin dnsmasq || true)}"
PYTHON="${PYTHON:-$(find_bin python3 || find_bin python || true)}"

# Is an x86_64 cross-compiler installed on this (arm64) system? Kept as a function so tests can stub it.
have_cross_gcc() { command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; }

# Programs the whole flow needs. Prints the missing ones, space separated.
missing_tools() {
  local t m=""
  for t in curl gpg openssl bsdtar; do command -v "$t" >/dev/null 2>&1 || m+="$t "; done
  [[ -n ${DNSMASQ:-} && -x ${DNSMASQ:-} ]] || m+="dnsmasq "
  [[ -n ${PYTHON:-} ]] || m+="python3 "
  printf '%s' "${m% }"
}

# =============================================================================
# Paths
# =============================================================================
ROOT="${NETBOOT_HOME:-$(default_netboot_root)}"
TFTP="$ROOT/tftp"
TFTP_SERVE="$ROOT/tftp-serve"
HTTP="$ROOT/http"
DL="$ROOT/downloads"
PIN_DIR="$ROOT/pins"
KEYS_DIR="$ROOT/keys"
SRC_DIR="$ROOT/src"
STATE="$ROOT/state"
ATTEST="$ROOT/attest"
ATTEST_GNUPG="$ATTEST/gnupg"
RUN="$ROOT/run"
LIB="$ROOT/lib"
DNSMASQ_CONF="$ROOT/dnsmasq.conf"
HTTP_LOG="$ROOT/http.log"
PIN_AUDIT="$STATE/pin-audit.log"

# =============================================================================
# Constants
# =============================================================================
PIN_SNAPSHOT_DATE="2026-10-08"
DEFAULT_IPXE_COMMIT="744cdb451ef28bc894df72b6b40fdf1fda04acfc"   # 2026-09-22, Michael Brown
IPXE_REPO="https://github.com/ipxe/ipxe.git"
WIMBOOT_VERSION="v2.9.0"
WIMBOOT_URL="https://github.com/ipxe/wimboot/releases/download/${WIMBOOT_VERSION}/wimboot"
# SHA-256 from the upstream GitHub release asset, independently checked against the downloaded bytes.
WIMBOOT_SHA256="5f067ccdc4d084d5bf77b6c853bd0f8402dfc2b4cd1b103d358993ae97fae8e3"
CT_API="https://api.certspotter.com/v1/issuances"
CT_HOST="api.certspotter.com"
KEYSERVER_UBUNTU="https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x"
KEYSERVER_OPENPGP="https://keys.openpgp.org/vks/v1/by-fingerprint/"
INFRA_HOSTS=(api.certspotter.com keyserver.ubuntu.com keys.openpgp.org github.com)
DEFAULT_UPSTREAM_REPO="https://github.com/SecTrollz/netboot-android.git"
UPSTREAM_PATH="netboot-android.sh"

# =============================================================================
# Settings (environment overrides)
# =============================================================================
declare -gA PRE_ENV=( [BOOT_LOADER]="${BOOT_LOADER:-}" [DISTRO]="${DISTRO:-}" [TARGET_ARCH]="${TARGET_ARCH:-}" [DHCP_MODE]="${DHCP_MODE:-}" [IFACE]="${IFACE:-}" [HTTP_PORT]="${HTTP_PORT:-}" [USB_NET_IFACE]="${USB_NET_IFACE:-}" [USB_NET_CIDR]="${USB_NET_CIDR:-}" )
CLI_SET=""
IFACE="${IFACE:-}"
HTTP_PORT="${HTTP_PORT:-8000}"
DISTRO="${DISTRO:-ubuntu}"
TARGET_ARCH="${TARGET_ARCH:-x86_64}"
DHCP_MODE="${DHCP_MODE:-auto}"            # auto | proxy | direct | usb
DIRECT_CIDR="${DIRECT_CIDR:-10.42.0.1/24}"
USB_NET_IFACE="${USB_NET_IFACE:-usb0}"
USB_NET_CIDR="${USB_NET_CIDR:-192.168.42.1/24}"
VERIFIED_BOOT="${VERIFIED_BOOT:-1}"
DEEP_VERIFY="${DEEP_VERIFY:-auto}"
INCLUDE_UCODE="${INCLUDE_UCODE:-1}"
IPXE_COMMIT="${IPXE_COMMIT:-$DEFAULT_IPXE_COMMIT}"
IPXE_CROSS="${IPXE_CROSS:-}"
IPXE_CC="${IPXE_CC:-}"
FALLBACK_SERVER="${FALLBACK_SERVER:-}"
TRUST_CA="${TRUST_CA:-}"
ALLOW_UNPINNED="${ALLOW_UNPINNED:-0}"
# auto (default): Ubuntu's signed chain where it exists, so Secure Boot never has to be touched; otherwise iPXE.
# ipxe (your own signed chain, needs Secure Boot off) | shim (Ubuntu's Secure Boot chain)
BOOT_LOADER_AUTO=1
[[ -n ${BOOT_LOADER:-} && $BOOT_LOADER != auto ]] && BOOT_LOADER_AUTO=0
BOOT_LOADER="${BOOT_LOADER:-auto}"
UBUNTU_ARCHIVE="${UBUNTU_ARCHIVE:-https://archive.ubuntu.com/ubuntu}"
# Ubuntu Archive Automatic Signing Keys (2018, 2012): the only keys accepted for archive metadata
UBUNTU_ARCHIVE_FPRS="${UBUNTU_ARCHIVE_FPRS:-F6ECB3762474EDA9D21B7022871920D1991BC93C 790BC7277767219C42C86F933B4FE6ACC0B21F32}"
ISO_FILE="${ISO_FILE:-}"                       # a file you already have (--iso PATH); it is verified before use
EXTRA_ISO_DIRS="${EXTRA_ISO_DIRS:-}"          # more folders to search for an earlier download, colon separated
KEY_MIN_SOURCES="${KEY_MIN_SOURCES:-2}"       # independent places that must agree on the vendor key
ALLOW_UNVERIFIED="${ALLOW_UNVERIFIED:-0}"
ACCEPT_SCRIPT_CHANGE="${ACCEPT_SCRIPT_CHANGE:-0}"
CT_BOOTSTRAP="${CT_BOOTSTRAP:-0}"
UPSTREAM_REPO="${UPSTREAM_REPO:-$DEFAULT_UPSTREAM_REPO}"
UPSTREAM_BRANCH="${UPSTREAM_BRANCH:-main}"
XBOX_NAME="${XBOX_NAME:-debian}"          # proot-distro container used to cross-compile on a phone
GITHUB_API_BASE="${GITHUB_API_BASE:-https://api.github.com}"
GITHUB_RAW_BASE="${GITHUB_RAW_BASE:-https://raw.githubusercontent.com}"
# SHA-256 of .github/workflows/build-ipxe.yml as reviewed. A cloud build is accepted only if it
# ran exactly this file. Change the workflow => update this value (tests enforce it).
WORKFLOW_SHA256="8e3f75dcea2216b7d189e35255588bf6d1245d3d044b49384b352d9430df155b"
IPXE_CLOUD_OK="${IPXE_CLOUD_OK:-0}"            # 1 lets --yes run the one-time cloud approval unattended
IPXE_ALLOW_UNATTESTED="${IPXE_ALLOW_UNATTESTED:-0}"
IPXE_CURL_OPTS="${IPXE_CURL_OPTS---proto =https --tlsv1.2}"   # tests may set this empty to talk to a local server
EXPECT_CODE="${EXPECT_CODE:-}"
# Settings saved by the guided offsite-backup setup. Read as plain NAME='value' lines
# (never executed); a variable already set in the environment wins.
load_saved_settings() {
  local f="$STATE/backup.conf" line name val
  [[ -r $f ]] || return 0
  while IFS= read -r line; do
    name=${line%%=*}; val=${line#*=}
    case "$name" in
      AUTO_BACKUP|BACKUP_DIR|BACKUP_KEEP|BACKUP_DL|BACKUP_GPG_PASSFILE|TERABOX_COOKIE_FILE|TERABOX_DIR|GDRIVE_REMOTE) ;;
      *) continue ;;
    esac
    [[ $val == \'*\' ]] || continue
    val=${val:1:${#val}-2}
    [[ $val != *\'* ]] || continue
    [[ -n ${!name:-} ]] || printf -v "$name" '%s' "$val"
  done < "$f"
}
load_saved_settings

AUTO_BACKUP="${AUTO_BACKUP:-0}"           # 0 (default): never back up unless asked. 1: back up before serve and clean (only if something changed)
BACKUP_DIR="${BACKUP_DIR:-$HOME/netboot-backups}"
BACKUP_KEEP="${BACKUP_KEEP:-5}"           # newest archives kept after each backup
BACKUP_DL="${BACKUP_DL:-0}"               # 1: include downloads/ (ISOs, large)
BACKUP_UPLOAD_CMD="${BACKUP_UPLOAD_CMD:-}" # offsite hook, run as: CMD FILE.gpg (for example a Terabox uploader)
BACKUP_GPG_PASSFILE="${BACKUP_GPG_PASSFILE:-}" # passphrase file; required to encrypt before upload
TERABOX_COOKIE_FILE="${TERABOX_COOKIE_FILE:-}" # file holding the Terabox ndus cookie (or set TERABOX_COOKIE)
TERABOX_DIR="${TERABOX_DIR:-/netboot-backups}" # remote folder on Terabox
TBC_REPO="${TBC_REPO:-https://github.com/fcr--/tbc.git}"   # unofficial Terabox CLI (MIT, Go)
TBC_COMMIT="${TBC_COMMIT:-4f1fb75d0defd5edfda9ae819873503af565055c}"
TBC_BIN="${TBC_BIN:-}"
GDRIVE_REMOTE="${GDRIVE_REMOTE:-}"        # rclone Drive remote and folder for Google One storage, e.g. gdrive:netboot-backups

# User overrides, captured before presets so they always win
U_ISO_URL="${ISO_URL:-}"
U_SUMS_URL="${SUMS_URL:-}"
U_SUMS_SIG_URL="${SUMS_SIG_URL:-}"
U_ISO_SIG_URL="${ISO_SIG_URL:-}"
U_KEY_FPR="${KEY_FPR:-}"
U_BOOT_ARGS="${BOOT_ARGS:-}"
U_MIN_FREE_MB="${MIN_FREE_MB:-}"
U_ISO_SHA256="${ISO_SHA256:-}"
WINDOWS_LANG="${WINDOWS_LANG:-}"

# Runtime state
SERVE_HTTP_PID=""
TAIL_PID=""
DNS_LOG=""
JID_DIRECT=""
JID_POWER=""
COMMAND=""
DRY_RUN=0
ASSUME_YES=0
GUIDE_REDO=0
GUIDE_SKIPPED=0
POSITIONAL=()
SIG_SIGNER=""
GIT_PIN_OPTS=()

# =============================================================================
# Output
# =============================================================================
if [[ -t 1 ]]; then
  C_RED=$'\033[0;31m'; C_GREEN=$'\033[0;32m'; C_YELLOW=$'\033[0;33m'
  C_CYAN=$'\033[0;36m'; C_BOLD=$'\033[1m'; C_RESET=$'\033[0m'
  C_DIM=$'\033[2m'; C_BLUE=$'\033[1;34m'
else
  C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; C_BOLD=""; C_RESET=""; C_DIM=""; C_BLUE=""
fi

info() { printf '%s[*]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; log_event WARN "$*"; }
err()  { printf '%s[-]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; log_event ERROR "$*"; }
# Exit-code classes. Plain `die "msg"` still works (code 1).
E_USAGE=2; E_ENV=10; E_NET=20; E_INTEGRITY=30; E_DISK=40; E_BUSY=50
LOG_FILE="$STATE/netboot.log"
BIG_BYTES=536870912   # files at or above this are "big" (rootfs, ISO)

log_event() {   # LEVEL message...  (never fails, never creates the state dir)
  [[ -d $STATE && ${LOG_QUIET:-0} != 1 ]] || return 0
  local lvl=$1; shift
  printf '%s %-5s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$lvl" "$*" >> "$LOG_FILE" 2>/dev/null || true
}

log_rotate() {  # keep 3 files of up to 1 MB
  [[ -f $LOG_FILE ]] || return 0
  local sz; sz=$(stat -c %s "$LOG_FILE" 2>/dev/null || echo 0)
  (( sz > 1048576 )) || return 0
  mv -f "$LOG_FILE.2" "$LOG_FILE.3" 2>/dev/null || true
  mv -f "$LOG_FILE.1" "$LOG_FILE.2" 2>/dev/null || true
  mv -f "$LOG_FILE" "$LOG_FILE.1" 2>/dev/null || true
}

next_step() { printf '%s    Next step: %s%s\n' "$C_BOLD" "$*" "$C_RESET" >&2; }

die() {
  local code=1
  if [[ ${1:-} =~ ^[0-9]+$ ]]; then code=$1; shift; fi
  err "$*"
  log_event ERROR "exit code=$code"
  case $code in
    "$E_ENV")       next_step "run '$0 doctor' to see what this device is missing." ;;
    "$E_NET")       next_step "check Wi-Fi/internet and run the same command again (downloads resume)." ;;
    "$E_INTEGRITY") next_step "do NOT serve. Run '$0 heal' to re-check and rebuild what is bad." ;;
    "$E_DISK")      next_step "free space (see '$0 status') or point NETBOOT_HOME at a larger internal drive." ;;
    "$E_BUSY")      next_step "wait for the other run to finish, or run '$0 status'." ;;
  esac
  exit "$code"
}

on_err() {   # ERR trap: only fires where set -e would exit, so it adds the "where"
  local rc=$1 line=$2 cmd=$3
  log_event ERROR "unexpected rc=$rc fn=${FUNCNAME[1]:-main} line=$line cmd=$cmd"
  err "Unexpected failure (exit $rc) in ${FUNCNAME[1]:-main}, line $line: $cmd"
  err "Details: $LOG_FILE   |   Try: $0 doctor"
}
set -E
trap 'on_err $? $LINENO "$BASH_COMMAND"' ERR

# ---- lock: one mutating command at a time; stale locks (dead owner) clear themselves
LOCK_DIR="$STATE/lock.d"
proc_start() { sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'; }
lock_owner_alive() {
  local pid st
  read -r pid st < "$LOCK_DIR/owner" 2>/dev/null || return 1
  [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null && [[ $(proc_start "$pid") == "$st" ]]
}
# Ownership is the whole process tree ($$ is the same in every subshell). Only the shell
# that took the lock (LOCK_AT) removes it, so a subshell finishing never frees its parent's lock.
LOCK_TREE=""
LOCK_AT=""
acquire_lock() {
  [[ $LOCK_TREE == "$$" ]] && return 0
  mkdir -p "$STATE"
  local tries=0 age me=$BASHPID
  while ! mkdir "$LOCK_DIR" 2>/dev/null; do
    if [[ -f $LOCK_DIR/owner ]]; then
      if ! lock_owner_alive; then warn "Clearing a stale lock left by a run that died."; rm -rf "$LOCK_DIR"; continue; fi
    else
      age=$(( $(date +%s) - $(stat -c %Y "$LOCK_DIR" 2>/dev/null || date +%s) ))
      if (( age > 10 )); then rm -rf "$LOCK_DIR"; continue; fi
    fi
    if (( ++tries > 3 )); then
      die "$E_BUSY" "Another netboot-android command is running (pid $(cut -d' ' -f1 "$LOCK_DIR/owner" 2>/dev/null || echo '?'))."
    fi
    sleep 1
  done
  printf '%s %s\n' "$$" "$(proc_start "$$")" > "$LOCK_DIR/owner"
  LOCK_TREE=$$; LOCK_AT=$me
  trap release_lock EXIT
}
release_lock() {
  if [[ $LOCK_TREE == "$$" && $LOCK_AT == "$BASHPID" ]]; then rm -rf "$LOCK_DIR"; LOCK_TREE=""; LOCK_AT=""; fi
}
with_lock() {
  local mine=1 rc=0
  [[ $LOCK_TREE == "$$" ]] && mine=0
  acquire_lock
  "$@" || rc=$?
  (( mine )) && release_lock
  return "$rc"
}

# ---- refuse to operate on dangerous locations (we rm -rf and chown -R under ROOT)
guard_root() {
  local r=${ROOT%/} probe p
  [[ $r == /* && ${#r} -ge 6 ]] || die "$E_USAGE" "Refusing NETBOOT_HOME='$ROOT' (must be an absolute path, not near /)."
  [[ $r != *"'"* && ! $r =~ [[:cntrl:]] ]] || \
    die "$E_USAGE" "Refusing NETBOOT_HOME with shell-unsafe quote or line-break characters."
  case "$r" in *"/../"*|*"/./"*|*/..|*/.) die "$E_USAGE" "Refusing NETBOOT_HOME with dot-segment path traversal." ;; esac
  [[ ! -L $r ]] || die "$E_USAGE" "Refusing a symlinked NETBOOT_HOME; use its resolved target path explicitly."
  for p in "$TFTP" "$TFTP_SERVE" "$HTTP" "$DL" "$PIN_DIR" "$KEYS_DIR" "$SRC_DIR" "$STATE" "$ATTEST" "$RUN" "$LIB"; do
    [[ ! -L $p ]] || die "$E_USAGE" "Refusing symlinked managed directory: $p"
  done
  case "$r" in
    "$HOME"|/home|/root|/usr|/etc|/bin|/sbin|/var|/data|/system|/sdcard|/storage|/storage/emulated/0)
      die "$E_USAGE" "Refusing NETBOOT_HOME='$ROOT': choose a dedicated writable data directory, or let the script select one." ;;
  esac
  probe=$r
  while [[ ! -e $probe && $probe != / ]]; do probe=${probe%/*}; [[ -n $probe ]] || probe=/; done
  [[ -d $probe && -w $probe && -x $probe ]] || \
    die "$E_ENV" "No writable parent storage for '$ROOT'. Set NETBOOT_HOME to a persistent, writable filesystem with large-file support."
  if [[ -e $r && ! -O $r && $(id -u) -ne 0 ]]; then
    die "$E_ENV" "$ROOT is owned by another user. Fix with: sudo chown -R $(id -u) '$ROOT'"
  fi
}

# ---- atomic writes: readers see the old file or the new one, never half of it
sync_file() { sync "$1" 2>/dev/null || true; }
atomic_write() {   # atomic_write FILE   (content on stdin)
  local f=$1 tmp
  tmp=$(mktemp "$f.XXXXXX") || return 1
  if cat > "$tmp"; then
    chmod 644 "$tmp"; sync_file "$tmp"; mv -f "$tmp" "$f"
  else
    rm -f "$tmp"; return 1
  fi
}
atomic_dir_swap() {   # atomic_dir_swap NEW TARGET: TARGET is replaced by NEW; old copy removed last
  local new=$1 target=$2 old="$2.old.$$"
  if [[ -e $target ]]; then
    mv -T "$target" "$old" && mv -T "$new" "$target" || { [[ -e $target ]] || mv -T "$old" "$target"; return 1; }
    rm -rf "$old"
  else
    mv -T "$new" "$target"
  fi
}

# ---- undo journal: every change outside ROOT is recorded first, so a crash can be undone
JOURNAL="$STATE/undo.d"
journal_seq_file="$STATE/undo.seq"
journal_sync() {
  sync "$1" 2>/dev/null || sync 2>/dev/null
}
journal_id_ok() {
  [[ ${1##*/} =~ ^([0-9]{1,20}|[0-9]{1,19}N)-[0-9]+-[0-9]+$ ]]
}
journal_path_ok() {
  journal_id_ok "$1" && [[ -f $1 && ! -L $1 ]]
}
journal_push() {   # Commit rollback before any host-side mutation.
  local cmd=$1 id tmp seqtmp epoch last=0 order
  [[ ! -L $ROOT && ! -L $STATE && ! -L $JOURNAL ]] || { err "Refusing a symlinked recovery-state path."; return 1; }
  mkdir -p "$STATE" "$JOURNAL" || return 1
  chmod 700 "$STATE" "$JOURNAL" || return 1
  journal_sync "$STATE" || return 1
  [[ ! -L $journal_seq_file ]] || { err "Refusing a symlinked recovery sequence."; return 1; }
  if [[ -e $journal_seq_file ]]; then
    [[ -f $journal_seq_file ]] || { err "Recovery sequence is not a regular file."; return 1; }
    last=$(cat "$journal_seq_file" 2>/dev/null) || return 1
    [[ $last =~ ^[0-9]{1,19}$ ]] || { err "Recovery sequence is malformed."; return 1; }
    last=$((10#$last))
  fi
  # Migrate ordering safely if a journal from an earlier build is still pending.
  local existing first
  for existing in "$JOURNAL"/*; do
    journal_id_ok "$existing" || continue
    first=${existing##*/}; first=${first%%-*}; first=${first%N}
    [[ $first =~ ^[0-9]{1,20}$ ]] || continue
    (( 10#$first > last )) && last=$((10#$first))
  done
  epoch=$(date +%s) || return 1
  [[ $epoch =~ ^[0-9]{1,10}$ ]] || { err "Could not read a valid clock for the recovery journal."; return 1; }
  order=$((10#$epoch * 1000000000))
  (( order > last )) || order=$((last+1))
  printf -v order '%019d' "$order"
  seqtmp=$(mktemp "$STATE/.undo-seq.XXXXXX") || return 1
  if ! printf '%s\n' "$order" > "$seqtmp" || ! chmod 600 "$seqtmp" ||
     ! journal_sync "$seqtmp" || ! mv -f "$seqtmp" "$journal_seq_file" ||
     ! journal_sync "$STATE"; then
    rm -f "$seqtmp"
    return 1
  fi
  id="${order}-$$-$RANDOM"
  while [[ -e $JOURNAL/$id || -L $JOURNAL/$id ]]; do id="${order}-$$-$RANDOM"; done
  tmp=$(mktemp "$JOURNAL/.pending.XXXXXX") || return 1
  if ! printf '%s\n' "$cmd" > "$tmp" || ! chmod 600 "$tmp" || ! journal_sync "$tmp" ||
     ! mv -f "$tmp" "$JOURNAL/$id" || ! journal_sync "$JOURNAL"; then
    rm -f "$tmp"
    err "Could not durably commit the recovery journal; refusing the host-side change."
    return 1
  fi
  printf '%s' "$id"
}
journal_replace() {   # Atomically update a still-pending compensation plan.
  local id=$1 cmd=$2 path="$JOURNAL/$1" tmp
  journal_path_ok "$path" || return 1
  tmp=$(mktemp "$JOURNAL/.pending.XXXXXX") || return 1
  if ! printf '%s\n' "$cmd" > "$tmp" || ! chmod 600 "$tmp" || ! journal_sync "$tmp" ||
     ! mv -f "$tmp" "$path" || ! journal_sync "$JOURNAL"; then
    rm -f "$tmp"
    return 1
  fi
}
journal_drop() {
  local path="$JOURNAL/$1"
  journal_path_ok "$path" || return 1
  rm -f "$path" && journal_sync "$JOURNAL"
}
journal_count() {
  local f n=0
  for f in "$JOURNAL"/[0-9]*-[0-9]*-[0-9]*; do [[ -e $f || -L $f ]] && n=$((n+1)); done
  echo "$n"
}
journal_apply() {
  local id=$1 path="$JOURNAL/$1" cmd
  journal_path_ok "$path" || { warn "Invalid or unreadable recovery record: $id"; return 1; }
  cmd=$(cat "$path" 2>/dev/null) || return 1
  [[ -n $cmd ]] || { warn "Empty recovery record retained: $id"; return 1; }
  if run_root "$cmd" >/dev/null 2>&1; then
    journal_drop "$id"
  else
    warn "Recovery record remains pending: $id. Retry with '$0 heal'."
    return 1
  fi
}
journal_replay() {   # Newest first; failed or malformed records remain for the next recovery attempt.
  local id n=0 failed=0 f sorted
  local -a ids=()
  [[ -d $JOURNAL ]] || return 0
  for f in "$JOURNAL"/[0-9]*-[0-9]*-[0-9]*; do
    [[ -e $f || -L $f ]] || continue
    if [[ -f $f && ! -L $f ]] && journal_id_ok "$f"; then
      ids+=("${f##*/}")
    else
      warn "Malformed recovery record retained for inspection: ${f##*/}"
      failed=$((failed+1))
    fi
  done
  if ((${#ids[@]})); then
    sorted=$(printf '%s\n' "${ids[@]}" | LC_ALL=C sort -r)
    ids=()
    while IFS= read -r id; do [[ -z $id ]] || ids+=("$id"); done <<<"$sorted"
    for id in "${ids[@]}"; do
      if journal_apply "$id"; then n=$((n+1)); else failed=$((failed+1)); fi
    done
  fi
  # A .pending file can only be left before the host mutation starts.
  for f in "$JOURNAL"/.pending.*; do [[ -f $f && ! -L $f ]] && rm -f "$f"; done
  (( n == 0 )) || { ok "Undid $n leftover system change(s) from an earlier run"; log_event INFO "journal replayed $n"; }
  (( failed == 0 )) || { warn "$failed recovery record(s) remain pending; host changes may still be active."; return 1; }
  return 0
}


banner() {
  printf '%s  netboot-android %s  -  verified PXE live boot%s\n\n' "$C_BOLD" "$SCRIPT_VERSION" "$C_RESET"
}

box() {
  local width=64 line dashes
  printf -v dashes '%*s' "$width" ''
  dashes=${dashes// /-}
  printf '+%s+\n' "$dashes"
  for line in "$@"; do printf '| %-62.62s |\n' "$line"; done
  printf '+%s+\n' "$dashes"
}

# =============================================================================
# Small helpers
# =============================================================================
need()       { command -v "$1" >/dev/null 2>&1 || die "$E_ENV" "Missing '$1'. Run: $0 deps"; }
today()      { date -u +%F; }
now_iso()    { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
sha256_of()  {
  if [[ -n ${PYTHON:-} && -f ${LIB:-/nonexistent}/hashfile.py ]] && (( $(file_size "$1") >= 67108864 )); then
    "$PYTHON" "$LIB/hashfile.py" "$1" sha256 | awk '{print $2}'
  else
    sha256sum "$1" | awk '{print $1}'
  fi
}
sha512_of()  { sha512sum "$1" | awk '{print $1}'; }
file_size()  { stat -c %s "$1" 2>/dev/null || wc -c <"$1" | tr -d ' '; }
file_mtime() { stat -c %Y "$1" 2>/dev/null || echo 0; }
# Free space in MB for a path. Android's built-in df has no -m, so use KB and fall back to stat -f.
free_mb() {
  local p=$1 kb a b
  while [[ ! -e $p && $p != / ]]; do p=$(dirname "$p"); done
  kb=$(df -Pk "$p" 2>/dev/null | awk 'NR==2{print $4}')
  [[ $kb =~ ^[0-9]+$ ]] || kb=$(df -k "$p" 2>/dev/null | awk 'END{print $4}')
  if ! [[ $kb =~ ^[0-9]+$ ]]; then
    read -r a b <<<"$(stat -f -c '%a %S' "$p" 2>/dev/null || true)"
    [[ ${a:-} =~ ^[0-9]+$ && ${b:-} =~ ^[0-9]+$ ]] && kb=$(( a * b / 1024 )) || kb=0
  fi
  echo $(( kb / 1024 ))
}
url_host()   { local u=${1#*://}; u=${u%%/*}; printf '%s' "${u%%:*}"; }
norm_fpr()   { printf '%s' "$1" | tr -d ' ' | tr 'a-f' 'A-F'; }
nproc_n()    { nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2; }
with_timeout() {
  if command -v timeout >/dev/null 2>&1; then timeout "$@"; else shift; "$@"; fi
}

# Runs a command string as root: su on Android, sudo on Linux, direct if root
run_root() {
  local cmd=$1
  if [[ $(id -u) -eq 0 ]]; then
    bash -c "$cmd"
  elif (( IS_ANDROID )); then
    su -c "$cmd"
  elif command -v sudo >/dev/null 2>&1; then
    sudo bash -c "$cmd"
  else
    die "$E_ENV" "Root is required for: $cmd"
  fi
}

# ip, falling back to root when SELinux blocks netlink for apps
ip_q() {
  ip "$@" 2>/dev/null && return 0
  run_root "ip $*" 2>/dev/null || true
}

int_to_ip() {
  local n=$1
  printf '%d.%d.%d.%d' $(( (n>>24)&255 )) $(( (n>>16)&255 )) $(( (n>>8)&255 )) $(( n&255 ))
}

ip_to_int() {
  local a b c d
  IFS=. read -r a b c d <<< "$1"
  echo $(( (a<<24) | (b<<16) | (c<<8) | d ))
}

prefix_to_mask_int() {
  local p=$1
  if (( p == 0 )); then echo 0; else echo $(( (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF )); fi
}

# =============================================================================
# Embedded trust data
# =============================================================================
# Vendor signing key fingerprints (primary keys). Each was confirmed on
# 2026-10-08 by verifying a real vendor signature and by matching copies on
# keyserver.ubuntu.com and keys.openpgp.org.
vendor_fpr() {
  case $1 in
    ubuntu|ubuntu24) echo 843938DF228D22F7B3742BC0D94AA3F0EFE21092 ;;   # Ubuntu CD Image Automatic Signing Key (2012)
    debian)          echo DF9B9C49EAA9298432589D76DA87E80D6294BE9B ;;   # Debian CD signing key
    fedora)          echo 36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6 ;;   # Fedora (44)
    arch)            echo 3E80CA1A8B89F69CBA57D98A76A5EF9054449A5C ;;   # Pierre Schmitz (Arch release engineering)
    systemrescue)    echo 0FF11AF081E98345594812037091115F8320B897 ;;   # signs with subkey 62989046EB5C7E985ECDF5DD3B0FEA9BE13CA3C9
    parrot)          echo B711822346552E4D92DA02DF7A8286AF0E81EE4A ;;   # Parrot Project (2024-2026)
    *) echo "" ;;
  esac
}

# TLS public-key pins (base64 SHA-256 of SPKI) from Certificate Transparency
# logs via Cert Spotter, 2026-10-08. Format: host|pin|valid-until.
# Leaf keys rotate, so expired entries are ignored automatically. Refresh
# with: ./netboot-android.sh pins refresh
pin_snapshot() {
  cat <<'PINS'
releases.ubuntu.com|YLQUSc2QLZp3YQFLcDl36sdYjZ9jhvE6OE3zRkrr3sw=|2026-11-24
cdimage.ubuntu.com|DtUUV3l5AsH815Ht0yUZ5ODCJuUzlxIEsRhPQq/pqCc=|2026-11-08
cdimage.debian.org|DI4tK0lQa8x393Bd7mn+ojCTVV6IomhMeYuM4YQrMm8=|2026-12-05
cdimage.debian.org|co1lCsTjz5s2WA96A/CTyr+bJ31Cq2YYYo+dtFLzNy4=|2026-11-13
download.fedoraproject.org|veHzOxBua8XiDU/Qq4qusnUYsntqrogXXFztkagcjSk=|2027-04-15
download.fedoraproject.org|dHP7QgL4HM4lXU69xqk6hLgjTQO8BPGpoMVJXdoqIqY=|2026-10-26
fedoraproject.org|veHzOxBua8XiDU/Qq4qusnUYsntqrogXXFztkagcjSk=|2027-04-15
fedoraproject.org|dHP7QgL4HM4lXU69xqk6hLgjTQO8BPGpoMVJXdoqIqY=|2026-10-26
geo.mirror.pkgbuild.com|b1LlXN3/roYiQ/TL1XPlNuyZgusNBepFsf+ncNZNgoE=|2026-12-19
geo.mirror.pkgbuild.com|3F5TKzFDHABjfAu2MLtvI/WS/aQR0f5jWkffj8fvaO8=|2026-12-06
geo.mirror.pkgbuild.com|12GUo1dh92vOFHEWHjVF1wJ8WxqUnt+jDOyBFG/n5zo=|2026-11-17
geo.mirror.pkgbuild.com|mWS8GzYw2Okm9NDd4fREGPD32DvgCY7x8H11BnBgCLc=|2026-11-16
geo.mirror.pkgbuild.com|T2vBp6mNQUYuJBbYF1opiyagLmTmV+kHDWC4WjGt5Bg=|2026-11-16
geo.mirror.pkgbuild.com|qqKZtuVMrIiDmnvQrxOt8eeokJimM0vc8hCPoXvYMtw=|2026-11-16
geo.mirror.pkgbuild.com|IwDO3+VXdCKHyAslz6AToKLa2kV/l+QVzN6bL2uEuiw=|2026-11-15
geo.mirror.pkgbuild.com|H15YnFFMKs5cJitZvcgz65EoAtP8nRHQZEMs8U46oWk=|2026-11-08
geo.mirror.pkgbuild.com|WtWsljT8Aa/QNKTeOCs8/TuWSyBXTiFPx7O3CJuBcQA=|2026-10-19
www.system-rescue.org|EhQCoPas5wgX8FXsoGsDm2v9tNadR69jVlR5KdDSgYw=|2026-12-08
www.system-rescue.org|LRqF+0dszMvmE0UR6BPPCIjILY+D5o9t2VlzdQS87/U=|2026-11-28
www.system-rescue.org|R9/lwT19znY1SYClTGc6QxGhaAuBzX5pIggALiBwt8E=|2026-11-15
deb.parrot.sh|2nTjNpZGkfdLb6CzR+PbyGP+5U9tCXcv/HOyOgcazyY=|2027-01-06
deb.parrot.sh|NAQ36hXTqv4wTWgCM6EtD+4ciLBhpoy3nCz9e4tpkys=|2026-12-31
deb.parrot.sh|VSTt0Y0F4Yr2PhE7XBz4jg1Ek4J3AyWIAW2M3N7E3Yg=|2026-12-26
deb.parrot.sh|C07FpB/7WWAD6nJs0MIkuSj7ZR6sgrLJwRqIGehsvFM=|2026-12-22
deb.parrot.sh|gq8rXgfn5fanWpBy5g1ihttZFkmUC5tsn3wpwKKiCrs=|2026-12-15
deb.parrot.sh|VwHad8+rPElZZDpH0mQJvko5MdQKX3kj3/wUDhvBQm8=|2026-12-07
deb.parrot.sh|k800pBiHhWxdEsTg348t/KS3e20kcPj5vG8OWwEvyN0=|2026-11-22
deb.parrot.sh|OgLHPiOcKCorp00hLaF9km7U6J3+16vpAbyHD2y6V6A=|2026-11-07
deb.parrot.sh|c73S9UeuHedl4yl+rdYHV7Jomx8Yh4wA4yY4OysDoBA=|2026-11-02
deb.parrot.sh|WAFZ4HUg+qAn//9P2Ve5wA0pClX4ZWdHLDYR/0rfQoI=|2026-11-02
deb.parrot.sh|hp7hlcOuvkjlHJ6Y8vh6x1hNMDHOhBml193G9QUm+fI=|2026-10-23
deb.parrot.sh|sRgmR8lKcuRE+bkQ3ciOC0x8pT0VRlEu6owT9ub/TGM=|2026-10-14
github.com|meCETS3rylPtpkuzw2XYUx4hWacPdhIAnnLKkse1Qy0=|2027-01-05
github.com|pfFOAV7A9aGG1JPoaj7ojL5PxeBjzFQyeqXo/yzYgVk=|2026-12-30
github.com|lNuax9RNol8Xx1GETur9frjXt+himsZHCLKOginvFyw=|2026-12-29
github.com|/wiL5vgOLgwED41WS0DNF8QiTBVR/P41Kd163tmFxK0=|2026-11-29
github.com|H9uod6WRojkMImDBHOwaYXN5vIq5IflYps+LWNEcasw=|2026-11-28
github.com|S2LUIbq4yUg5w+MYbj5LZOWAZAzaeNGJ9rTTc4GjvBQ=|2026-11-27
github.com|CK8m/7jgxetIjGRQHDEZcSPRwrP0bo9sTv/9rjSIMEY=|2026-11-13
github.com|n/xOtrq7ePTfDAqo2Z2J9dGMYNI5cCT3WjxKmTqi+vo=|2026-11-07
github.com|XAC60embheF1DJl42bJrHCTBRN0pAVx4REVcw/nwvWI=|2026-11-01
github.com|p4MbBTfU3MTzqPxM2Cjv0q3WON8L6FqSzam65NVEkcM=|2026-10-31
api.certspotter.com|Pv8AWvn3imPfPKOpERpxmBG0oxLWh9TDYq6s9jBuJgk=|2027-03-26
api.certspotter.com|hIR+D5jX6YpL8Ay6J53koQoZvECrspduxe4rirSZG+A=|2026-12-11
keyserver.ubuntu.com|I3Stb+KYVv/KB6EHtwOkuXBy5/h52/tcjwTd7hQkL4Q=|2026-12-13
keys.openpgp.org|YcNMBEsmXJLmI+QTvt96sXJYKRyKly7E1CpdHrWd4gQ=|2026-12-06
downloads.sourceforge.net|plIiByEC6/GfELBaKaoQbX1RJT+Qv/p4z4/XCwSdmt0=|2026-12-28
downloads.sourceforge.net|xukqmiFhsRYQXHSKhpiYb/g7DWLABvgG5QytZYJxEmg=|2026-12-07
downloads.sourceforge.net|76RvucAALTT2CpRI2h5/BXJr84b/45iBZL0XmmXeV48=|2026-12-07
downloads.sourceforge.net|LaiUy+35/oWlajGxd9YGkpK3gRJZ5v1lXyChIAnjpxY=|2026-11-11
downloads.sourceforge.net|qthElIbSyCMAUNBxF2FTITrtVSX+z+Ejfw/uQIYAdQ4=|2026-11-10
downloads.sourceforge.net|qWJ55RIO3a4OuKfAsUyM6kOVf2Sh/0MYXz4i687pNgw=|2026-11-10
downloads.sourceforge.net|Cytv3Mgnthuc1CSoUTJoaamdJ+7wXRyWKXE9ycyz4ek=|2026-11-10
downloads.sourceforge.net|M/b3f2/pAZx0+ovysltIifKhyJ1jZCNALm+OYRmsJ/0=|2026-11-10
downloads.sourceforge.net|hnF4acnsOv/FVoZpqcBD0tUpwlYzAxvlvdcugMULjfY=|2026-11-10
PINS
}

# =============================================================================
# Distro and architecture presets
# =============================================================================
# File layouts and boot parameters were read from the vendors' own ISOs and
# GRUB configs on 2026-10-08. If a vendor changes its layout, extract falls
# back to discovering the files.
only_x86() {
  [[ $TARGET_ARCH == x86_64 ]] || {
    if [[ $DISTRO == windows || $DISTRO == win11 ]]; then
      die "$DISTRO: the WIM-based PXE path currently supports x86_64 only. Use --arch x86_64."
    else
      die "$DISTRO: the vendor publishes no $TARGET_ARCH live image. Use --arch x86_64."
    fi
  }
}

set_distro() {
  case "$TARGET_ARCH" in
    x86_64|amd64)  TARGET_ARCH=x86_64; DEB_ARCH=amd64 ;;
    arm64|aarch64) TARGET_ARCH=arm64;  DEB_ARCH=arm64 ;;
    *) die "Unknown TARGET_ARCH '$TARGET_ARCH'. Use: x86_64, arm64" ;;
  esac

  P_FAMILY=""; P_ISO_URL=""; P_SUMS_URL=""; P_SUMS_SIG_URL=""; P_SUMS_CLEARSIGNED=0
  P_SUMS_ALGO=sha256; P_ISO_SIG_URL=""; P_KEY_EXTRA_URL=""
  P_KERNEL=""; P_INITRD=""; P_ROOTFS=""; P_EXTRA_ARGS=""
  P_MIN_MB=4096; P_RAM_GB=4; P_ISO_MB=0; P_LABEL=""

  local base
  case "$DISTRO" in
    ubuntu)
      P_FAMILY=casper; P_KERNEL=casper/vmlinuz; P_INITRD=casper/initrd
      if [[ $TARGET_ARCH == x86_64 ]]; then
        base=https://releases.ubuntu.com/26.04.1
        P_ISO_URL="$base/ubuntu-26.04.1-desktop-amd64.iso"
        P_ISO_MB=6182; P_RAM_GB=10; P_MIN_MB=7000
      else
        base=https://cdimage.ubuntu.com/releases/26.04.1/release
        P_ISO_URL="$base/ubuntu-26.04.1-desktop-arm64.iso"
        P_ISO_MB=3962; P_RAM_GB=7; P_MIN_MB=4800
      fi
      P_SUMS_URL="$base/SHA256SUMS"; P_SUMS_SIG_URL="$base/SHA256SUMS.gpg"
      P_LABEL="Ubuntu 26.04.1 LTS desktop"
      ;;
    ubuntu24)
      only_x86
      P_FAMILY=casper; P_KERNEL=casper/vmlinuz; P_INITRD=casper/initrd
      base=https://releases.ubuntu.com/noble
      P_ISO_URL="$base/ubuntu-24.04.5.1-desktop-amd64.iso"
      P_SUMS_URL="$base/SHA256SUMS"; P_SUMS_SIG_URL="$base/SHA256SUMS.gpg"
      P_ISO_MB=5960; P_RAM_GB=10; P_MIN_MB=6800
      P_LABEL="Ubuntu 24.04.5.1 LTS desktop"
      ;;
    debian)
      only_x86
      P_FAMILY=live; P_KERNEL=live/vmlinuz; P_INITRD=live/initrd.img; P_ROOTFS=live/filesystem.squashfs
      base=https://cdimage.debian.org/debian-cd/current-live/amd64/iso-hybrid
      P_ISO_URL="$base/debian-live-13.7.0-amd64-standard.iso"
      P_SUMS_URL="$base/SHA256SUMS"; P_SUMS_SIG_URL="$base/SHA256SUMS.sign"
      P_ISO_MB=1926; P_RAM_GB=4; P_MIN_MB=3600
      P_LABEL="Debian 13.7.0 live (standard)"
      ;;
    fedora)
      only_x86
      P_FAMILY=dracut
      P_KERNEL=boot/x86_64/loader/linux; P_INITRD=boot/x86_64/loader/initrd; P_ROOTFS=LiveOS/squashfs.img
      base=https://download.fedoraproject.org/pub/fedora/linux/releases/44/Workstation/x86_64/iso
      P_ISO_URL="$base/Fedora-Workstation-Live-44-1.7.x86_64.iso"
      P_SUMS_URL="$base/Fedora-Workstation-44-1.7-x86_64-CHECKSUM"; P_SUMS_CLEARSIGNED=1
      P_KEY_EXTRA_URL="https://fedoraproject.org/fedora.gpg"
      P_ISO_MB=2719; P_RAM_GB=6; P_MIN_MB=6000
      P_LABEL="Fedora Workstation 44 live"
      ;;
    arch)
      only_x86
      P_FAMILY=archiso
      P_KERNEL=arch/boot/x86_64/vmlinuz-linux; P_INITRD=arch/boot/x86_64/initramfs-linux.img
      P_ROOTFS=arch/x86_64/airootfs.sfs
      base=https://geo.mirror.pkgbuild.com/iso/latest
      P_ISO_URL="$base/archlinux-x86_64.iso"
      P_ISO_SIG_URL="$base/archlinux-x86_64.iso.sig"
      P_SUMS_URL="$base/sha256sums.txt"      # unsigned; secondary check behind the ISO signature
      P_ISO_MB=1564; P_RAM_GB=4; P_MIN_MB=3200
      P_LABEL="Arch Linux (latest monthly ISO)"
      ;;
    systemrescue)
      only_x86
      P_FAMILY=archiso
      P_KERNEL=sysresccd/boot/x86_64/vmlinuz; P_INITRD=sysresccd/boot/x86_64/sysresccd.img
      P_ROOTFS=sysresccd/x86_64/airootfs.sfs; P_EXTRA_ARGS="iomem=relaxed"
      P_ISO_URL="https://downloads.sourceforge.net/project/systemrescuecd/sysresccd-x86/13.02/systemrescue-13.02-amd64.iso"
      P_ISO_SIG_URL="https://www.system-rescue.org/releases/13.02/systemrescue-13.02-amd64.iso.asc"
      P_SUMS_URL="https://www.system-rescue.org/releases/13.02/systemrescue-13.02-amd64.iso.sha512"
      P_SUMS_ALGO=sha512
      P_ISO_MB=1350; P_RAM_GB=4; P_MIN_MB=3000
      P_LABEL="SystemRescue 13.02"
      ;;
    parrot)
      P_FAMILY=live; P_KERNEL=live/vmlinuz; P_INITRD=live/initrd.img; P_ROOTFS=live/filesystem.squashfs
      P_ISO_URL="https://deb.parrot.sh/parrot/iso/7.4/Parrot-security-7.4_${DEB_ARCH}.iso"
      P_SUMS_URL="https://deb.parrot.sh/parrot/iso/7.4/signed-hashes.txt"; P_SUMS_CLEARSIGNED=1
      P_SUMS_ALGO=sha512
      if [[ $TARGET_ARCH == x86_64 ]]; then P_ISO_MB=8279; else P_ISO_MB=7982; fi
      P_RAM_GB=12; P_MIN_MB=17000
      P_LABEL="Parrot Security 7.4"
      ;;
    windows|win11)
      only_x86
      P_FAMILY=wimboot
      P_KERNEL=wimboot; P_INITRD=sources/boot.wim; P_ROOTFS=boot/bcd
      P_ISO_MB=5500; P_RAM_GB=4; P_MIN_MB=6000
      P_LABEL="Windows Setup (WIM-based ISO via wimboot)"
      ;;
    *)
      die "Unknown DISTRO '$DISTRO'. Use: ubuntu, ubuntu24, debian, fedora, arch, systemrescue, parrot, windows"
      ;;
  esac

  FAMILY=$P_FAMILY
  ISO_URL=${U_ISO_URL:-$P_ISO_URL}
  if [[ -n $U_ISO_URL && -z $U_SUMS_URL && -z $U_ISO_SIG_URL ]]; then
    warn "ISO_URL overridden. The preset checksum and signature URLs still apply, so the new file must be listed there."
  fi
  SUMS_URL=${U_SUMS_URL:-$P_SUMS_URL}
  SUMS_SIG_URL=${U_SUMS_SIG_URL:-$P_SUMS_SIG_URL}
  SUMS_CLEARSIGNED=$P_SUMS_CLEARSIGNED
  [[ -n $U_SUMS_SIG_URL ]] && SUMS_CLEARSIGNED=0
  SUMS_ALGO=$P_SUMS_ALGO
  ISO_SIG_URL=${U_ISO_SIG_URL:-$P_ISO_SIG_URL}
  KEY_EXTRA_URL=$P_KEY_EXTRA_URL
  case "$DISTRO" in
    ubuntu|ubuntu24)   # keys.openpgp.org does not carry Ubuntu's CD key; Ubuntu's own archive does
      [[ -n $KEY_EXTRA_URL ]] || KEY_EXTRA_URL="deb:https://archive.ubuntu.com/ubuntu/pool/main/u/ubuntu-keyring/|ubuntu-keyring|usr/share/keyrings/ubuntu-cdimage-keyring.gpg" ;;
  esac
  KEY_FPR=$(norm_fpr "${U_KEY_FPR:-$(vendor_fpr "$DISTRO")}")
  MIN_FREE_MB=${U_MIN_FREE_MB:-$P_MIN_MB}
  CLIENT_RAM_GB=$P_RAM_GB

  ISO_NAME=$(basename "${ISO_URL%%\?*}")
  if [[ $DISTRO == windows || $DISTRO == win11 ]]; then
    ISO_NAME=$(basename "${ISO_FILE:-windows.iso}")
    [[ -n $ISO_NAME && $ISO_NAME != "." && $ISO_NAME != "/" ]] || ISO_NAME=windows.iso
  fi
  ISO_SHA256=${U_ISO_SHA256,,}
  ISO="$ROOT/$DISTRO-$TARGET_ARCH.iso"
  ISO_VERIFIED="$ISO.verified"
  SUMS_FILE="$DL/$DISTRO-$TARGET_ARCH.sums"
  ISO_SIG_FILE="$DL/$DISTRO-$TARGET_ARCH.iso.sig"
  VERIFY_REC="$STATE/$DISTRO-$TARGET_ARCH.verify"
  LAYOUT="$STATE/$DISTRO-$TARGET_ARCH.layout"
  MANIFEST="$STATE/$DISTRO-$TARGET_ARCH.manifest"
  GNUPG_HOME="$ROOT/gnupg/$DISTRO"
  IPXE_BUILT="$STATE/ipxe-$TARGET_ARCH.built-from"
  WIN_PIN_SOURCE=""
  WIN_PIN_LANG=""
  WIN_API_SKU=""
  if [[ $DISTRO == windows || $DISTRO == win11 ]]; then
    if [[ ${U_ISO_SHA256,,} =~ ^[[:xdigit:]]{64}$ ]]; then
      WIN_PIN_SOURCE="operator-supplied"
    elif [[ -z $ISO_SHA256 ]]; then
      windows_pin_load || true
    else
      WIN_PIN_SOURCE="microsoft-official-sha256"
    fi
  fi
  # No choice for you to make: the signed route is used whenever it exists
  if [[ $BOOT_LOADER_AUTO == 1 || $BOOT_LOADER == auto ]]; then
    BOOT_LOADER_AUTO=1
    if shim_supported; then BOOT_LOADER=shim; else BOOT_LOADER=ipxe; fi
  fi
}

# iPXE binaries served for the current target architecture
# Files the PC downloads first. In shim mode these are Ubuntu's signed shim and grub.
boot_files() {
  if [[ $BOOT_LOADER == shim ]]; then echo shimx64.efi; echo grubx64.efi; echo mmx64.efi; else ipxe_files_for_arch; fi
}
shim_supported() { [[ $TARGET_ARCH == x86_64 && ( $DISTRO == ubuntu || $DISTRO == ubuntu24 ) ]]; }

ipxe_files_for_arch() {
  if [[ $TARGET_ARCH == x86_64 ]]; then
    echo ipxe.efi; echo undionly.kpxe
  else
    echo ipxe-arm64.efi
  fi
}

# =============================================================================
# Helper programs (written at runtime)
# =============================================================================
write_libs() {
  mkdir -p "$LIB"

  cat > "$LIB/ct_parse.py" <<'PYEOF'
import base64, datetime, json, sys

def parse_time(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))

def covers(name, host):
    if name == host:
        return True
    return name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]

mode = sys.argv[1]
if mode == "page":
    data = json.load(open(sys.argv[2]))
    print(len(data), data[-1]["id"] if data else "")
    sys.exit(0)

host = sys.argv[2]
now = datetime.datetime.now(datetime.timezone.utc)
pins = {}
for path in sys.argv[3:]:
    for c in json.load(open(path)):
        try:
            if parse_time(c["not_after"]) < now or parse_time(c["not_before"]) > now:
                continue
        except Exception:
            continue
        rev = c.get("revocation") or {}
        if rev.get("revoked") or c.get("revoked"):
            continue
        if not any(covers(n, host) for n in c.get("dns_names", [])):
            continue
        key = base64.b64encode(bytes.fromhex(c["pubkey_sha256"])).decode()
        until = c["not_after"][:10]
        issuer = ((c.get("issuer") or {}).get("friendly_name") or "unknown").replace(" ", "_")
        if key not in pins or pins[key][0] < until:
            pins[key] = (until, issuer)
for key, (until, issuer) in sorted(pins.items(), key=lambda kv: kv[1][0], reverse=True):
    print(key, until, issuer)
PYEOF

  cat > "$LIB/httpd.py" <<'PYEOF'
import logging
import logging.handlers
import hashlib
import mimetypes
import os
import posixpath
import re
import signal
import socket
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

bind, port, root = sys.argv[1], int(sys.argv[2]), os.path.realpath(sys.argv[3])
allow = {os.path.realpath(p) for p in os.environ.get("HTTPD_ALLOW", "").split(os.pathsep) if p}
manifest_path = os.environ.get("HTTPD_MANIFEST")
if not manifest_path:
    raise SystemExit("missing integrity manifest; refusing to serve")
served_rel = set()
try:
    with open(manifest_path, "r", encoding="utf-8") as manifest:
        for line in manifest:
            fields = line.rstrip("\n").split(" ", 2)
            if len(fields) != 3 or not fields[2].startswith("http/"):
                continue
            rel = fields[2][5:]
            normalized = posixpath.normpath(rel)
            if rel and not rel.startswith("/") and normalized != "." and not normalized.startswith("../"):
                served_rel.add(normalized)
except OSError as exc:
    raise SystemExit("cannot read integrity manifest: %s" % exc)
if not served_rel:
    raise SystemExit("integrity manifest contains no HTTP files; refusing to serve")
max_conn = int(os.environ.get("HTTPD_MAX_CONN", "16"))
log_path = os.environ.get("HTTPD_LOG")

log = logging.getLogger("httpd")
log.setLevel(logging.INFO)
handler = (logging.handlers.RotatingFileHandler(log_path, maxBytes=1 << 20, backupCount=3)
           if log_path else logging.StreamHandler(sys.stderr))
handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%S"))
log.addHandler(handler)

slots = threading.BoundedSemaphore(max_conn)
stats_lock = threading.Lock()
stats = {"requests": 0, "bytes": 0}
RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")
iso_pin = os.environ.get("HTTPD_ISO_SHA256", "").strip().lower()
iso_path = os.environ.get("HTTPD_ISO_PATH", "")
if iso_pin:
    if not re.fullmatch(r"[0-9a-f]{64}", iso_pin) or not iso_path:
        raise SystemExit("invalid pinned ISO configuration")
    h = hashlib.sha256()
    with open(iso_path, "rb") as iso:
        for chunk in iter(lambda: iso.read(4 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != iso_pin:
        raise SystemExit("Windows ISO SHA-256 differs from its configured pin; refusing to serve")
    log.info("pinned ISO SHA-256 verified before listening")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "netboot-android"
    timeout = 60

    def log_message(self, fmt, *args):
        pass

    def _finish(self, status, sent, started):
        log.info("%s %s %s %d %d %.2fs", self.client_address[0], self.command,
                 self.path, status, sent, time.time() - started)
        with stats_lock:
            stats["requests"] += 1
            stats["bytes"] += sent

    def _simple(self, code, text, extra=None):
        body = (text + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True
        return code

    def _resolve(self):
        path = unquote(urlsplit(self.path).path)
        if "\x00" in path:
            return None
        rel = path.lstrip("/")
        normalized = posixpath.normpath(rel)
        if not rel or normalized == "." or normalized.startswith("../") or normalized not in served_rel:
            return None
        fs = os.path.realpath(os.path.join(root, normalized))
        if fs == root or fs.startswith(root + os.sep) or fs in allow:
            return fs
        return None

    def _serve(self):
        started = time.time()
        if urlsplit(self.path).path == "/healthz":
            with stats_lock:
                text = "ok requests=%d bytes=%d" % (stats["requests"], stats["bytes"])
            self._simple(200, text)
            return
        if not slots.acquire(blocking=False):
            self._finish(self._simple(503, "busy, retry shortly", {"Retry-After": "2"}), 0, started)
            return
        try:
            fs = self._resolve()
            if fs is None:
                self._finish(self._simple(403, "forbidden"), 0, started)
                return
            try:
                f = open(fs, "rb")
                st = os.fstat(f.fileno())
            except OSError:
                self._finish(self._simple(404, "not found"), 0, started)
                return
            with f:
                if not stat.S_ISREG(st.st_mode):
                    self._finish(self._simple(404, "not found"), 0, started)
                    return
                size = st.st_size
                start, end, status = 0, size - 1, 200
                match = RANGE_RE.match(self.headers.get("Range", "").strip())
                if match and (match.group(1) or match.group(2)):
                    first, last = match.groups()
                    if first == "":
                        count = int(last)
                        start = max(size - count, 0)
                        end = size - 1
                        bad = count == 0
                    else:
                        start = int(first)
                        end = min(int(last), size - 1) if last else size - 1
                        bad = start >= size or start > end
                    if bad:
                        self._finish(self._simple(416, "range not satisfiable",
                                                  {"Content-Range": "bytes */%d" % size}), 0, started)
                        return
                    status = 206
                length = max(end - start + 1, 0)
                ctype = "text/plain" if fs.endswith(".ipxe") else (
                    mimetypes.guess_type(fs)[0] or "application/octet-stream")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(length))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Last-Modified", self.date_time_string(st.st_mtime))
                if status == 206:
                    self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
                self.send_header("Connection", "close")
                self.end_headers()
                sent = 0
                if self.command != "HEAD" and length > 0:
                    try:
                        sent = self.connection.sendfile(f, start, length)
                    except (OSError, socket.timeout):
                        sent = 0
                self.close_connection = True
                self._finish(status, sent, started)
        finally:
            slots.release()

    do_GET = _serve
    do_HEAD = _serve


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, socket.timeout)):
            return
        log.exception("error handling %s", client_address)


server = Server((bind, port), Handler)


def stop(*_):
    threading.Thread(target=server.shutdown, daemon=True).start()


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
log.info("listening on %s:%d root=%s max_conn=%d", bind, port, root, max_conn)
server.serve_forever()
PYEOF

  cat > "$LIB/findbytes.py" <<'PYEOF'
import mmap, sys
needle = bytes.fromhex(sys.argv[2])
with open(sys.argv[1], "rb") as f:
    try:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            sys.exit(0 if m.find(needle) >= 0 else 1)
    except ValueError:      # empty file
        sys.exit(1)
PYEOF

  # One pass over a big file: several digests at once, without evicting the page cache.
  cat > "$LIB/hashfile.py" <<'PYEOF'
import hashlib, os, sys

path = sys.argv[1]
names = sys.argv[2].split(",") if len(sys.argv) > 2 else ["sha256"]
digests = [hashlib.new(n) for n in names]
CHUNK = 4 << 20
DROP_EVERY = 256 << 20
buf = bytearray(CHUNK)
view = memoryview(buf)
fd = os.open(path, os.O_RDONLY)
try:
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_SEQUENTIAL)
    except (AttributeError, OSError):
        pass
    done = dropped = 0
    while True:
        n = os.readv(fd, [view])
        if n == 0:
            break
        part = view[:n]
        for d in digests:
            d.update(part)
        done += n
        if done - dropped >= DROP_EVERY:
            try:
                os.posix_fadvise(fd, dropped, done - dropped, os.POSIX_FADV_DONTNEED)
            except (AttributeError, OSError):
                pass
            dropped = done
finally:
    os.close(fd)
for name, d in zip(names, digests):
    print(name, d.hexdigest())
PYEOF

  # Parse only Microsoft-published Windows ISO hashes and download metadata.
  # The caller still validates hashes, URL hosts, TLS pins, and file bytes.
  cat > "$LIB/windows_iso.py" <<'PYEOF'
import html.parser
import json
import re
import sys
from urllib.parse import urlsplit

class PageParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows = []
        self.row = None
        self.cell = None
        self.select_product = False
        self.option = None
        self.editions = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "tr":
            self.row = []
        elif tag in ("td", "th") and self.row is not None:
            self.cell = []
        elif tag == "select":
            self.select_product = a.get("id") == "product-edition"
        elif tag == "option" and self.select_product:
            self.option = [a.get("value", ""), []]

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)
        if self.option is not None:
            self.option[1].append(data)

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append(" ".join(" ".join(self.cell).split()))
            self.cell = None
        elif tag == "tr" and self.row is not None:
            if len(self.row) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", self.row[1].strip()):
                self.rows.append((self.row[0].strip(), self.row[1].strip().lower()))
            self.row = None
        elif tag == "option" and self.option is not None:
            value, text = self.option
            self.editions.append((value, " ".join(" ".join(text).split())))
            self.option = None
        elif tag == "select":
            self.select_product = False

def normalized_language(value):
    value = re.sub(r"\s+(?:32|64)-bit\s*$", "", value.strip(), flags=re.I)
    return " ".join(value.casefold().split())

def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)

if len(sys.argv) < 3:
    fail("usage: windows_iso.py hashes|edition|languages|match|links FILE [VALUE]")

mode, path = sys.argv[1:3]
if mode in ("hashes", "edition"):
    parser = PageParser()
    with open(path, encoding="utf-8", errors="replace") as f:
        parser.feed(f.read())
    if mode == "hashes":
        seen = set()
        for label, digest in parser.rows:
            key = normalized_language(label)
            if key and key not in seen:
                print(label.replace("\t", " ") + "\t" + digest)
                seen.add(key)
        if not seen:
            fail("No Microsoft SHA-256 rows found; the page layout may have changed.")
    else:
        arch = sys.argv[3] if len(sys.argv) > 3 else "x86_64"
        wanted = "x64 devices" if arch == "x86_64" else "Arm64"
        values = [value for value, text in parser.editions
                  if value.isdigit() and "multi-edition iso" in text.casefold()
                  and wanted.casefold() in text.casefold()]
        if len(values) != 1:
            fail("Could not uniquely identify Microsoft's Windows ISO product edition.")
        print(values[0])
elif mode == "languages":
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception as e:
        fail("Microsoft language response is not valid JSON: " + str(e))
    rows = data.get("Skus") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows:
        fail("Microsoft did not return a language list.")
    for row in rows:
        if not isinstance(row, dict):
            continue
        ident = str(row.get("Id", ""))
        lang = str(row.get("Language", ""))
        label = str(row.get("LocalizedLanguage", ""))
        if ident.isdigit() and lang and label:
            print("\t".join(x.replace("\t", " ").replace("\n", " ")
                            for x in (ident, lang, label)))
elif mode == "match":
    wanted = normalized_language(sys.argv[3] if len(sys.argv) > 3 else "")
    parser = PageParser()
    with open(path, encoding="utf-8", errors="replace") as f:
        parser.feed(f.read())
    matches = [digest for label, digest in parser.rows
               if normalized_language(label) == wanted]
    if len(set(matches)) != 1:
        fail("Microsoft's checksum table does not uniquely match this language label.")
    print(matches[0])
elif mode == "links":
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception as e:
        fail("Microsoft download response is not valid JSON: " + str(e))
    rows = data.get("ProductDownloadOptions") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows:
        fail("Microsoft did not return an ISO download link.")
    candidates = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        uri = str(row.get("Uri", ""))
        kind = str(row.get("DownloadType", ""))
        parsed = urlsplit(uri)
        host = (parsed.hostname or "").lower()
        # Microsoft's current page labels ISO options as enum 1/isox64. The
        # x64 product-edition selector is also checked before this result is used.
        x64_iso = kind.strip().casefold() in ("1", "isox64", "64-bit", "iso64")
        if (parsed.scheme == "https" and host.endswith(".microsoft.com")
                and parsed.username is None and parsed.password is None
                and x64_iso):
            candidates.append(uri)
    if len(candidates) != 1:
        fail("Microsoft did not return exactly one HTTPS ISO link on a microsoft.com host.")
    print(candidates[0])
else:
    fail("unknown mode: " + mode)
PYEOF
}

# =============================================================================
# Network detection
# =============================================================================
iface_cidr() {
  ip_q -4 -o addr show dev "$1" | awk '{print $4}' | grep -v '^127\.' | head -n1 || true
}

auto_iface() {
  local name cidr score best="" bestscore=0
  while read -r name cidr; do
    [[ -z ${name:-} ]] && continue
    case $name in
      lo|rmnet*|ccmni*|dummy*|tun*|wg*|v4-*|clat*|docker*|veth*|br-*|virbr*|ip6tnl*|sit*|p2p*) continue ;;
    esac
    case $cidr in 127.*|169.254.*) continue ;; esac
    case $name in
      wlan0)            score=60 ;;
      eth*|en*)         score=55 ;;
      wlan*|wl*)        score=50 ;;
      ap*|swlan*|softap*) score=30 ;;
      usb*|rndis*|ncm*) score=25 ;;
      *)                score=10 ;;
    esac
    if (( score > bestscore )); then best=$name; bestscore=$score; fi
  done <<<"$(ip_q -4 -o addr show | awk '{print $2, $4}')"

  if [[ -z $best && $DHCP_MODE == direct ]]; then
    best=$(ip_q -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' \
           | grep -E '^(eth|usb|rndis|ncm|en)' | head -n1 || true)
  fi
  printf '%s' "$best"
}

# Sets IFACE, MODE, PHONE_IP, PREFIX_LEN, NET, MASK, BASE_URL, IS_HOTSPOT
resolve_network() {
  if [[ $DHCP_MODE == usb ]]; then
    [[ -z $IFACE || $IFACE == "$USB_NET_IFACE" ]] || die "$E_USAGE" "USB network mode uses USB_NET_IFACE=$USB_NET_IFACE; change USB_NET_IFACE instead of --iface."
    local usb_ip=${USB_NET_CIDR%/*} usb_prefix=${USB_NET_CIDR#*/} part
    local -a _usb_octets=()
    [[ $USB_NET_CIDR == */* && $usb_ip =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ && $usb_prefix =~ ^(0|[1-9][0-9]?)$ ]] || \
      die "$E_USAGE" "USB_NET_CIDR must be a valid IPv4 CIDR such as 192.168.42.1/24."
    IFS=. read -r -a _usb_octets <<<"$usb_ip"
    for part in "${_usb_octets[@]}"; do
      [[ $part =~ ^(0|[1-9][0-9]{0,2})$ ]] && (( part <= 255 )) || die "$E_USAGE" "Invalid IPv4 address in USB_NET_CIDR: $USB_NET_CIDR"
    done
    (( 10#$usb_prefix >= 1 && 10#$usb_prefix <= 30 )) || die "$E_USAGE" "USB_NET_CIDR must have a prefix from /1 through /30."
    IFACE=$USB_NET_IFACE
  fi
  [[ -n $IFACE ]] || IFACE=$(auto_iface)
  [[ -n $IFACE ]] || die "No usable network interface. Connect to Wi-Fi or Ethernet, or set IFACE=..."
  [[ $IFACE =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "$E_USAGE" "Invalid network interface name: $IFACE"

  local cidr
  cidr=$(iface_cidr "$IFACE")

  MODE=$DHCP_MODE
  if [[ $MODE == usb ]]; then
    (( IS_ANDROID )) || die "$E_ENV" "USB gadget network mode is Android-only. Use --mode direct with a USB Ethernet adapter on Linux."
    MODE=direct
    cidr=$USB_NET_CIDR
    DIRECT_CIDR=$USB_NET_CIDR
  fi
  if [[ $MODE == auto ]]; then
    if [[ -z $cidr && $IFACE =~ ^(eth|usb|rndis|ncm|en) ]]; then MODE=direct; else MODE=proxy; fi
  fi
  case $MODE in proxy|direct) ;; *) die "DHCP_MODE must be auto, proxy, or direct" ;; esac

  if [[ $MODE == direct && -z $cidr ]]; then cidr=$DIRECT_CIDR; fi
  [[ -n $cidr ]] || die "$IFACE has no IPv4 address. Connect it, or use --mode direct for a cable to the PC."

  local prefix ipint maskint part
  local -a _cidr_octets=()
  PHONE_IP=${cidr%/*}
  prefix=${cidr#*/}
  [[ $PHONE_IP =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ && $prefix =~ ^(0|[1-9][0-9]?)$ ]] || die "$E_USAGE" "Invalid IPv4 CIDR for $IFACE: $cidr"
  IFS=. read -r -a _cidr_octets <<<"$PHONE_IP"
  for part in "${_cidr_octets[@]}"; do (( part <= 255 )) || die "$E_USAGE" "Invalid IPv4 address in $cidr"; done
  (( 10#$prefix >= 1 && 10#$prefix <= 30 )) || die "$E_USAGE" "Subnet /$prefix on $IFACE is too small for PXE clients."

  ipint=$(ip_to_int "$PHONE_IP")
  maskint=$(prefix_to_mask_int "$prefix")
  if [[ $DHCP_MODE == usb ]]; then
    NET=$(int_to_ip $(( ipint & maskint )))
  else
    NET="${NET:-$(int_to_ip $(( ipint & maskint )))}"
  fi
  MASK=$(int_to_ip "$maskint")
  PREFIX_LEN=$prefix
  BASE_URL="http://${PHONE_IP}:${HTTP_PORT}"

  IS_HOTSPOT=0
  [[ $IFACE =~ ^(ap|swlan|softap) ]] && IS_HOTSPOT=1
  return 0
}

# DHCP pool for direct mode, kept clear of the phone's own address
direct_pool() {
  local netint size start end phone
  netint=$(ip_to_int "$NET")
  phone=$(ip_to_int "$PHONE_IP")
  if [[ $DHCP_MODE == usb && $PREFIX_LEN == 24 ]]; then
    start=$(( netint + 10 ))
    end=$(( netint + 50 ))
    if (( phone >= start && phone <= end )); then
      if (( phone > start )); then end=$(( phone - 1 )); else start=$(( phone + 1 )); fi
    fi
  else
    size=$(( 1 << (32 - PREFIX_LEN) ))
    start=$(( netint + size / 4 ))
    end=$(( netint + size - 2 ))
    (( end - start > 100 )) && end=$(( start + 100 ))
    if (( phone >= start && phone <= end )); then start=$(( phone + 1 )); fi
  fi
  (( start <= end )) || die "Cannot fit a DHCP pool in $NET/$PREFIX_LEN"
  POOL_START=$(int_to_ip "$start")
  POOL_END=$(int_to_ip "$end")
}

# =============================================================================
# Ports
# =============================================================================
# port_in_use PROTO PORT   (PROTO: tcp | udp)
port_in_use() {
  local proto=$1 port=$2 out hex
  if ss -H -ln >/dev/null 2>&1; then
    if [[ $proto == udp ]]; then
      out=$(ss -H -lun "sport = :$port" 2>/dev/null || true)
    else
      out=$(ss -H -ltn "sport = :$port" 2>/dev/null || true)
    fi
    [[ -n $out ]]
    return
  fi
  hex=$(printf '%04X' "$port")
  out=$( { cat "/proc/net/$proto" "/proc/net/${proto}6" 2>/dev/null \
          || run_root "cat /proc/net/$proto /proc/net/${proto}6" 2>/dev/null; } || true)
  if [[ $proto == tcp ]]; then
    awk -v p=":$hex" '$2 ~ p"$" && $4=="0A"' <<<"$out" | grep -q .
  else
    awk -v p=":$hex" '$2 ~ p"$"' <<<"$out" | grep -q .
  fi
}

# =============================================================================
# TLS pinning and Certificate Transparency validation
# =============================================================================
audit() { mkdir -p "$STATE"; printf '%s %s\n' "$(now_iso)" "$*" >> "$PIN_AUDIT"; }

# Active pins for a host: refreshed file first, then the embedded snapshot.
# Expired entries are dropped.
active_pins() {
  local host=$1 t
  t=$(today)
  if [[ -s $PIN_DIR/$host ]]; then
    awk -v t="$t" '$2 >= t {print $1}' "$PIN_DIR/$host"
  else
    pin_snapshot | awk -F'|' -v h="$host" -v t="$t" '$1==h && $3 >= t {print $2}'
  fi
}

pins_curl_arg() {
  active_pins "$1" | awk 'NF{printf "%ssha256//%s", (n++ ? ";" : ""), $1}'
}

served_spki() {
  local host=$1 pem
  pem=$(with_timeout 20 openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null \
        | openssl x509 2>/dev/null) || true
  [[ -n $pem ]] || return 1
  printf '%s\n' "$pem" | openssl x509 -pubkey -noout 2>/dev/null \
    | openssl pkey -pubin -outform der 2>/dev/null \
    | openssl dgst -sha256 -binary | openssl base64 -A
}

# vfetch URL DEST [protected|strict]
#   protected: the content is checked afterwards (signature or fingerprint), so a
#              redirect to an unpinned mirror is allowed over CA-validated TLS.
#   strict:    the content is trusted on transport alone, so a pin is required.
# A pin MISMATCH is always fatal: it is evidence of interception.
vfetch() {
  local url=$1 dest=$2 mode=${3:-protected} hop=0 host pins out rc code next
  mkdir -p "$(dirname "$dest")"
  while (( hop < 6 )); do
    host=$(url_host "$url")
    pins=$(pins_curl_arg "$host")
    local -a popt=()
    if [[ -n $pins ]]; then
      popt=(--pinnedpubkey "$pins")
    elif [[ $mode == protected ]]; then
      info "No pin for $host; using CA-validated TLS (content is verified afterwards)"
    elif [[ $ALLOW_UNPINNED == 1 ]]; then
      warn "No pin for $host. Fetching unpinned because ALLOW_UNPINNED=1"
    else
      die "No certificate pin for $host. Run: $0 pins refresh $host"
    fi

    rc=0
    out=$(curl -sS --proto '=https' --tlsv1.2 --max-redirs 0 --connect-timeout 20 --max-time 900 \
            "${popt[@]+"${popt[@]}"}" -o "$dest.tmp" -w '%{http_code} %{redirect_url}' "$url") || rc=$?
    case $rc in
      0) ;;
      90) rm -f "$dest.tmp"; audit "$host PIN-MISMATCH url=$url"
          die "PIN MISMATCH for $host. The key it presented is not a pinned key. This is what TLS interception looks like. If the site rotated its certificate, run: $0 pins refresh $host" ;;
      35|51|58|59|60|83)
          rm -f "$dest.tmp"; die "TLS verification failed for $host (curl error $rc)" ;;
      *)  rm -f "$dest.tmp"; die "Fetch failed for $url (curl error $rc)" ;;
    esac

    code=${out%% *}
    next=${out#* }
    if [[ $code == 2?? ]]; then
      mv -f "$dest.tmp" "$dest"
      return 0
    elif [[ $code == 3?? && -n $next ]]; then
      rm -f "$dest.tmp"
      url=$next
      hop=$((hop+1))
      continue
    else
      rm -f "$dest.tmp"
      die "HTTP $code for $url"
    fi
  done
  die "Too many redirects for $1"
}

# GET against the CT API, pinned
ct_get() {
  local url=$1 dest=$2 pins rc=0
  pins=$(pins_curl_arg "$CT_HOST")
  if [[ -n $pins ]]; then
    curl -fsS --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 120 \
         --pinnedpubkey "$pins" -o "$dest" "$url" || rc=$?
  elif [[ $CT_BOOTSTRAP == 1 ]]; then
    warn "No valid pin for $CT_HOST. Bootstrapping over CA-validated TLS (CT_BOOTSTRAP=1)."
    curl -fsS --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 120 -o "$dest" "$url" || rc=$?
  else
    die "No valid pin for $CT_HOST (embedded pins expired). Run once with CT_BOOTSTRAP=1 on a network you trust."
  fi
  case $rc in
    0)  return 0 ;;
    90) audit "$CT_HOST PIN-MISMATCH"; die "PIN MISMATCH for $CT_HOST. Possible TLS interception." ;;
    22) err "CT API refused the request (rate limit or HTTP error). Wait a few minutes and retry."; return 1 ;;
    *)  err "CT API request failed (curl error $rc)"; return 1 ;;
  esac
}

# Prints "spki until issuer" lines for all current, unrevoked certs covering HOST
ct_current() {
  local host=$1 tmp=$2 dom after page pinfo n last f
  local -a files=() doms=("$host")
  local parent=${host#*.}
  [[ $parent == *.* ]] && doms+=("$parent")
  for dom in "${doms[@]}"; do
    after=""; page=0
    while (( page < 40 )); do
      f="$tmp/ct.$dom.$page.json"
      ct_get "$CT_API?domain=$dom&expand=dns_names&expand=issuer&expand=revocation${after:+&after=$after}" "$f" || return 1
      pinfo=$("$PYTHON" "$LIB/ct_parse.py" page "$f") || return 1
      read -r n last <<<"$pinfo"
      if (( n == 0 )); then rm -f "$f"; break; fi
      files+=("$f")
      after=$last
      page=$((page+1))
      sleep 1
    done
  done
  (( ${#files[@]} )) || return 0
  "$PYTHON" "$LIB/ct_parse.py" pins "$host" "${files[@]}"
}

pin_hosts_for_target() {
  local u h
  {
    echo "$CT_HOST"
    for u in "$SUMS_URL" "$SUMS_SIG_URL" "$ISO_SIG_URL" "$KEY_EXTRA_URL"; do
      [[ -n $u ]] && url_host "$u" && echo
    done
    for h in "${INFRA_HOSTS[@]}"; do echo "$h"; done
  } | awk 'NF && !seen[$0]++'
}

# External validation: the key each server presents must be in the CT log set
pins_refresh() {
  need openssl; need curl
  [[ -n $PYTHON ]] || die "python3 is required. Run: $0 deps"
  write_libs
  mkdir -p "$PIN_DIR" "$STATE"

  local -a hosts=("$@")
  if (( ${#hosts[@]} == 0 )); then mapfile -t hosts <<<"$(pin_hosts_for_target)"; fi

  local tmp h served fails=0 n
  tmp=$(mktemp -d)
  for h in "${hosts[@]}"; do
    info "Checking $h against Certificate Transparency"
    if ! ct_current "$h" "$tmp" > "$tmp/$h.pins"; then
      err "$h: CT lookup failed"; audit "$h CT-LOOKUP-FAILED"; fails=$((fails+1)); continue
    fi
    n=$(grep -c . "$tmp/$h.pins" || true)
    if (( n == 0 )); then
      err "$h: CT shows no currently valid certificate"; audit "$h CT-EMPTY"; fails=$((fails+1)); continue
    fi

    served=$(served_spki "$h" || true)
    if [[ -z $served ]]; then
      err "$h: could not read the served certificate"; audit "$h SERVED-UNREADABLE"; fails=$((fails+1)); continue
    fi

    if awk '{print $1}' "$tmp/$h.pins" | grep -qxF "$served"; then
      awk -v src="ct:$(today)" '{print $1, $2, src}' "$tmp/$h.pins" > "$PIN_DIR/$h"
      ok "$h: served key is in CT ($n current keys pinned)"
      audit "$h OK served=$served ct_keys=$n"
    else
      err "$h: INTERCEPTION SUSPECTED. Served key sha256//$served is not in the CT log set."
      err "    Pins for $h were NOT updated. Do not download over this network."
      audit "$h INTERCEPTION served=$served"
      fails=$((fails+1))
    fi
  done
  rm -rf "$tmp"
  if (( fails )); then
    err "$fails host(s) failed CT validation. Details: $PIN_AUDIT"
    return 1
  fi
  ok "All hosts validated against CT"
}

pins_show() {
  local h t src
  t=$(today)
  info "Pins in use (expired entries hidden). Snapshot date: $PIN_SNAPSHOT_DATE"
  for h in $( { pin_snapshot | cut -d'|' -f1; ls "$PIN_DIR" 2>/dev/null || true; } | sort -u ); do
    if [[ -s $PIN_DIR/$h ]]; then src="refreshed"; else src="snapshot"; fi
    printf '  %-28s %-9s %s valid pin(s)\n' "$h" "$src" "$(active_pins "$h" | grep -c . || true)"
  done
}

# =============================================================================
# OpenPGP: multi-source keys and strict signature checks
# =============================================================================
key_fprs_of() {
  local scratch=$1 file=$2
  gpg --homedir "$scratch" --batch --no-tty --with-colons --show-keys "$file" 2>/dev/null \
    | awk -F: '$1=="fpr"{print $10}'
}

# Newest NAME_*_all.deb listed in an HTML directory index (stdin)
latest_deb_name() {   # latest_deb_name PKG < index.html
  grep -o "$1_[0-9][0-9A-Za-z.+~:-]*_all\.deb" | sort -uV | tail -n1
}

# Pulls one file out of a .deb (an ar archive holding data.tar.*)
deb_extract_member() {   # deb_extract_member DEB MEMBER_PATH DEST
  local deb=$1 member=$2 dest=$3
  need bsdtar
  bsdtar -xOf "$deb" 'data.tar*' 2>/dev/null | bsdtar -xOf - "./$member" > "$dest.tmp" 2>/dev/null \
    && [[ -s $dest.tmp ]] && mv -f "$dest.tmp" "$dest" || { rm -f "$dest.tmp"; return 1; }
}

# A key source is either an https URL, or  deb:BASEURL|PACKAGE|PATH-INSIDE-PACKAGE
fetch_key_source() {   # fetch_key_source SRC DEST
  local src=$1 dest=$2
  if [[ $src == deb:* ]]; then
    local spec=${src#deb:} base pkg member idx name
    base=${spec%%|*}; spec=${spec#*|}; pkg=${spec%%|*}; member=${spec#*|}
    idx=$(mktemp)
    vfetch "$base" "$idx" protected || { rm -f "$idx"; return 1; }
    name=$(latest_deb_name "$pkg" < "$idx"); rm -f "$idx"
    [[ -n $name ]] || return 1
    vfetch "$base$name" "$dest.deb" protected || return 1
    deb_extract_member "$dest.deb" "$member" "$dest"; local rc=$?
    rm -f "$dest.deb"
    return $rc
  fi
  vfetch "$src" "$dest" protected
}

prepare_keyring() {
  need gpg
  [[ -n $KEY_FPR ]] || die "No signing key fingerprint for $DISTRO. Set KEY_FPR."
  mkdir -p "$GNUPG_HOME" "$KEYS_DIR/$DISTRO"
  chmod 700 "$GNUPG_HOME"
  [[ -f $GNUPG_HOME/.ready-$KEY_FPR ]] && return 0

  info "Fetching signing key $KEY_FPR from independent sources"
  local scratch src f fprs i=0 agree=0
  scratch=$(mktemp -d); chmod 700 "$scratch"
  : > "$GNUPG_HOME/source-fprs"

  local -a srcs=("${KEYSERVER_UBUNTU}${KEY_FPR}" "${KEYSERVER_OPENPGP}${KEY_FPR}")
  [[ -n $KEY_EXTRA_URL ]] && srcs+=("$KEY_EXTRA_URL")

  for src in "${srcs[@]}"; do
    i=$((i+1))
    f="$KEYS_DIR/$DISTRO/key.$i.asc"
    if ( fetch_key_source "$src" "$f" ); then
      fprs=$(key_fprs_of "$scratch" "$f")
      if grep -qx "$KEY_FPR" <<<"$fprs"; then
        agree=$((agree+1))
        printf '%s %s\n' "$i" "$(tr '\n' ' ' <<<"$fprs")" >> "$GNUPG_HOME/source-fprs"
        gpg --homedir "$GNUPG_HOME" --batch --no-tty --quiet --import "$f" 2>/dev/null || true
        ok "Source $i ($(url_host "$src")) has key $KEY_FPR"
      else
        warn "Source $i ($(url_host "$src")) did not return key $KEY_FPR"
      fi
    else
      warn "Source $i ($(url_host "$src")) unreachable"
    fi
  done
  rm -rf "$scratch"

  if (( agree < KEY_MIN_SOURCES )); then
    die "$E_NET" "Key $KEY_FPR was confirmed by only $agree source(s); $KEY_MIN_SOURCES are required. Nothing was downloaded or deleted. Check your internet and run the same step again. (To accept one source, whose key matches the fingerprint built into this script, set KEY_MIN_SOURCES=1.)"
  fi
  gpg --homedir "$GNUPG_HOME" --batch --no-tty --list-keys "$KEY_FPR" >/dev/null 2>&1 \
    || die "Key $KEY_FPR could not be imported into the keyring"
  touch "$GNUPG_HOME/.ready-$KEY_FPR"
  ok "Signing key confirmed by $agree independent sources"
}

# Accepts only a good signature by KEY_FPR, made by a (sub)key present on at least 2 sources
sig_ok() {
  local st=$1 sigkey="" primary="" count=0 rest
  grep -q '^\[GNUPG:\] GOODSIG ' "$st" || return 1
  if grep -qE '^\[GNUPG:\] (BADSIG|EXPKEYSIG|REVKEYSIG|EXPSIG|ERRSIG) ' "$st"; then return 1; fi
  validsig=$(awk '$2=="VALIDSIG"{print $3, $NF}' "$st" | head -n1) || return 1
  read -r sigkey primary <<<"$validsig"
  [[ $primary == "$KEY_FPR" ]] || return 1
  while read -r _ rest; do
    if grep -qw "$sigkey" <<<"$rest"; then count=$((count+1)); fi
  done < "$GNUPG_HOME/source-fprs"
  (( count >= KEY_MIN_SOURCES )) || return 1
  SIG_SIGNER=$sigkey
}

record() { printf '%s\n' "$*" >> "$VERIFY_REC.tmp"; }

verify_detached() {
  local sig=$1 data=$2 label=$3 st
  st=$(mktemp)
  gpg --homedir "$GNUPG_HOME" --batch --no-tty --status-file "$st" --verify "$sig" "$data" >/dev/null 2>&1 || true
  if sig_ok "$st"; then
    ok "$label: signature valid (signing key $SIG_SIGNER)"
    record "SIG label=\"$label\" signer=$SIG_SIGNER primary=$KEY_FPR"
    rm -f "$st"; return 0
  fi
  rm -f "$st"
  err "$label: signature INVALID or not made by $KEY_FPR"
  return 1
}

# Writes only the signed portion of a clearsigned file to OUT
verify_clearsigned() {
  local in=$1 out=$2 label=$3 st
  st=$(mktemp)
  gpg --homedir "$GNUPG_HOME" --batch --no-tty --yes --status-file "$st" --output "$out" --decrypt "$in" >/dev/null 2>&1 || true
  if sig_ok "$st" && [[ -s $out ]]; then
    ok "$label: clearsigned content valid (signing key $SIG_SIGNER)"
    record "SIG label=\"$label\" signer=$SIG_SIGNER primary=$KEY_FPR clearsigned=1"
    rm -f "$st"; return 0
  fi
  rm -f "$st" "$out"
  err "$label: clearsigned signature INVALID or not made by $KEY_FPR"
  return 1
}

# Finds the expected hash for NAME in GNU ("hash  name", "hash *name") or
# BSD ("ALGO (name) = hash") format, keeping only hashes of the right length
sums_lookup() {
  local list=$1 name=$2 algo=$3 len
  case $algo in sha256) len=64 ;; sha512) len=128 ;; *) return 1 ;; esac
  awk -v f="$name" -v L="$len" '
    /^[A-Za-z0-9-]+ \(.*\) = [0-9a-fA-F]+[[:space:]]*$/ {
      n=$0; sub(/^[A-Za-z0-9-]+ \(/, "", n); sub(/\) = .*$/, "", n); h=$NF
      if (n == f && length(h) == L) { print tolower(h); exit }
      next
    }
    NF >= 2 && $1 ~ /^[0-9a-fA-F]+$/ {
      n=$2; sub(/^\*/, "", n)
      if (n == f && length($1) == L) { print tolower($1); exit }
    }' "$list"
}

# =============================================================================
# Local attestation identity
# =============================================================================
attest_fpr() {
  [[ -s $ATTEST/attest.fpr ]] && cat "$ATTEST/attest.fpr" || true
}

ca_fpr_hex() {
  [[ -s ${1:-$ATTEST/ca.crt} ]] || return 1
  openssl x509 -in "${1:-$ATTEST/ca.crt}" -outform DER | sha256sum | awk '{print $1}'
}

openssl_has_not_before() {
  openssl x509 -help 2>&1 | grep -q -- '-not_before'
}

attest_init() {
  need gpg; need openssl
  mkdir -p "$ATTEST" "$ATTEST_GNUPG" "$ATTEST/reports"
  chmod 700 "$ATTEST" "$ATTEST_GNUPG"

  if [[ -z $(attest_fpr) ]]; then
    info "Generating the attestation signing key (ed25519, stays on this device)"
    gpg --homedir "$ATTEST_GNUPG" --batch --no-tty --passphrase '' \
        --quick-gen-key "netboot-android attestation <attest@$(hostname 2>/dev/null || echo device)>" ed25519 sign never \
        >/dev/null 2>&1 || die "Could not generate the attestation key"
    gpg --homedir "$ATTEST_GNUPG" --batch --with-colons --list-secret-keys 2>/dev/null \
      | awk -F: '$1=="fpr"{print $10; exit}' > "$ATTEST/attest.fpr"
    gpg --homedir "$ATTEST_GNUPG" --batch --armor --export "$(attest_fpr)" > "$ATTEST/attest-key.asc"
    ok "Attestation key: $(attest_fpr)"
  else
    ok "Attestation key exists: $(attest_fpr)"
  fi

  if [[ ! -s $ATTEST/ca.crt ]]; then
    info "Generating the boot code-signing CA (RSA 3072)"
    local -a validity=(-days 7300)
    if openssl_has_not_before; then
      # Backdated start so a client with a wrong clock still accepts it
      validity=(-not_before 20200101000000Z -not_after 20450101000000Z)
    fi
    openssl req -x509 -newkey rsa:3072 -nodes -sha256 "${validity[@]}" \
      -subj "/CN=netboot-android attestation CA" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -keyout "$ATTEST/ca.key" -out "$ATTEST/ca.crt" 2>/dev/null \
      || die "CA generation failed"
    openssl req -newkey rsa:3072 -nodes -sha256 -subj "/CN=netboot-android code signing" \
      -keyout "$ATTEST/codesign.key" -out "$ATTEST/codesign.csr" 2>/dev/null \
      || die "Code-signing key generation failed"
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' \
      > "$ATTEST/codesign.ext"
    openssl x509 -req -in "$ATTEST/codesign.csr" -CA "$ATTEST/ca.crt" -CAkey "$ATTEST/ca.key" \
      -CAcreateserial -sha256 "${validity[@]}" -extfile "$ATTEST/codesign.ext" \
      -out "$ATTEST/codesign.crt" 2>/dev/null || die "Code-signing certificate failed"
    openssl verify -CAfile "$ATTEST/ca.crt" "$ATTEST/codesign.crt" >/dev/null \
      || die "Code-signing certificate does not chain to the CA"
    chmod 600 "$ATTEST/ca.key" "$ATTEST/codesign.key"
    rm -f "$ATTEST/codesign.csr"
    ok "Boot CA SHA-256: $(ca_fpr_hex)"
  else
    ok "Boot CA exists: $(ca_fpr_hex)"
  fi

  warn "Write down the two fingerprints above on another device. They are your external reference."
}

cms_sign() {
  local f=$1
  openssl cms -sign -binary -noattr -in "$f" \
    -signer "$ATTEST/codesign.crt" -inkey "$ATTEST/codesign.key" \
    -certfile "$ATTEST/ca.crt" -outform DER -out "$f.sig" \
    || die "Signing failed for $f"
}

# =============================================================================
# Script self-integrity
# =============================================================================
self_sign() {
  [[ -n $(attest_fpr) ]] || die "Run: $0 attest-init first"
  local h
  h=$(sha256_of "$SELF")
  printf '%s  %s\n' "$h" "$SCRIPT_VERSION" > "$ATTEST/script.sha256"
  gpg --homedir "$ATTEST_GNUPG" --batch --no-tty --yes --local-user "$(attest_fpr)" \
      --armor --detach-sign --output "$ATTEST/script.sha256.asc" "$ATTEST/script.sha256" \
      || die "Self-signing failed"
  ok "Script hash signed: $h"
  info "Compare this hash with a copy of the script kept on another device."
}

self_status() {   # prints: unset | bad | changed | ok   (never dies)
  if [[ ! -s $ATTEST/script.sha256 || ! -s $ATTEST/script.sha256.asc ]]; then echo unset; return 0; fi
  local st rec cur
  st=$(mktemp)
  gpg --homedir "$ATTEST_GNUPG" --batch --no-tty --status-file "$st" \
      --verify "$ATTEST/script.sha256.asc" "$ATTEST/script.sha256" >/dev/null 2>&1 || true
  if ! awk -v f="$(attest_fpr)" '$2=="VALIDSIG" && $NF==f {found=1} END{exit !found}' "$st"; then
    rm -f "$st"; echo bad; return 0
  fi
  rm -f "$st"
  cur=$(sha256_of "$SELF"); rec=$(awk '{print $1}' "$ATTEST/script.sha256")
  if [[ $cur != "$rec" ]]; then echo changed; else echo ok; fi
}

self_check_soft() {   # for interactive entry points: a *changed* script can be re-signed on the spot
  [[ $(self_status) != unset ]] || return 0   # first run: the guide sets this up, no scary warning
  if [[ $(self_status) == changed ]] && { [[ -t 0 ]] || [[ $ASSUME_YES == 1 ]]; }; then
    warn "This script was updated since you last signed it."
    hint "If you just updated it yourself or pulled a new version, that is normal."
    if ask_yn "Trust this version and re-sign it now?" n; then self_sign; return 0; fi
  fi
  self_check
}

self_check() {
  case "$(self_status)" in
    unset)
      warn "Self-attestation is not set up. Run: $0 attest-init, then $0 self-sign" ;;
    bad)
      die "$E_INTEGRITY" "The signed script hash record failed verification. The attestation files may have been altered." ;;
    changed)
      if [[ $ACCEPT_SCRIPT_CHANGE == 1 ]]; then
        warn "Script changed since it was signed (ACCEPT_SCRIPT_CHANGE=1). Run $0 self-sign to record the new version."
      else
        err "This script changed since it was last self-signed."
        next_step "if YOU updated or edited it: run '$0 self-sign', then run your command again. If you did not, stop and compare '$0 fingerprints' with another device."
        exit "$E_INTEGRITY"
      fi ;;
  esac
}

show_fingerprints() {
  echo
  box \
    "EXTERNAL REFERENCE VALUES" \
    "Compare these with copies kept on another device." \
    "" \
    "Script SHA-256:" \
    "  $(sha256_of "$SELF")" \
    "Attestation key:" \
    "  $(attest_fpr || true)" \
    "Boot CA SHA-256:" \
    "  $(ca_fpr_hex 2>/dev/null || echo 'not created')" \
    "iPXE commit:" \
    "  $IPXE_COMMIT" \
    "Release time:" \
    "  $( [[ -n $RELEASE_TIME ]] && epoch_to_iso "$RELEASE_TIME" || echo 'not stamped')" \
    "Release code:" \
    "  $( [[ -n $RELEASE_TIME ]] && release_code "$SELF" "$RELEASE_TIME" | awk '{print $2}' || echo 'not stamped')"
  echo
}

# =============================================================================
# Dependencies
# =============================================================================
deps() {
  info "Installing packages"
  if (( IS_TERMUX )); then
    pkg update -y
    pkg install -y dnsmasq python libarchive bsdtar curl iproute2 procps openssl openssl-tool gnupg git \
                   clang make perl binutils liblzma xz-utils coreutils
    termux-wake-lock 2>/dev/null || warn "termux-wake-lock unavailable (install Termux:API to keep the CPU awake)"
  elif command -v apt-get >/dev/null 2>&1; then
    run_root "apt-get update && apt-get install -y dnsmasq python3 libarchive-tools curl iproute2 openssl gnupg git build-essential perl liblzma-dev"
    if [[ $(uname -m) == aarch64 && $TARGET_ARCH == x86_64 ]]; then
      info "This is an arm64 system and the PC is x86_64: adding the x86_64 cross-compiler"
      run_root "apt-get install -y gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu" \
        || warn "Could not install the x86_64 cross-compiler here. Try: apt-get install gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu"
    fi
  elif command -v dnf >/dev/null 2>&1; then
    run_root "dnf install -y dnsmasq python3 bsdtar curl iproute openssl gnupg2 git gcc make perl xz-devel"
  elif command -v pacman >/dev/null 2>&1; then
    run_root "pacman -Sy --needed --noconfirm dnsmasq python libarchive curl iproute2 openssl gnupg git base-devel perl xz"
  elif command -v apk >/dev/null 2>&1; then
    run_root "apk add dnsmasq python3 libarchive-tools curl iproute2 openssl gnupg git build-base perl xz-dev"
  else
    die "Unknown package manager. Install manually: dnsmasq python3 bsdtar curl iproute2 openssl gnupg git gcc make perl liblzma headers"
  fi
  hash -r 2>/dev/null || true
  DNSMASQ=$(find_bin dnsmasq || true)
  PYTHON=$(find_bin python3 || find_bin python || true)
  local still; still=$(missing_tools)
  if [[ -n $still ]]; then
    if (( IS_TERMUX )); then
      die "$E_ENV" "The install finished but these programs are still missing: $still. On Termux try: pkg install openssl-tool bsdtar dnsmasq gnupg curl python"
    fi
    die "$E_ENV" "The install finished but these programs are still missing: $still. Install them with your package manager and run again."
  fi
  ok "Packages installed and every required program is present"
}

# =============================================================================
# Pinned git transport
# =============================================================================
# Sets GIT_PIN_OPTS to the git options that pin github.com's TLS key
git_pin_opts() {
  GIT_PIN_OPTS=()
  local pins
  pins=$(pins_curl_arg github.com)
  if [[ -n $pins ]]; then
    GIT_PIN_OPTS=(-c "http.pinnedPubkey=$pins")
  elif [[ $ALLOW_UNPINNED == 1 ]]; then
    warn "No pin for github.com. Using git unpinned (ALLOW_UNPINNED=1). Commit hashes still pin the content."
  else
    die "No valid pin for github.com. Run: $0 pins refresh github.com"
  fi
}

# =============================================================================
# Release stamp and upstream verification
# =============================================================================
# HMAC-SHA256 of FILE keyed by the exact upload time. Prints "fullhex shortcode".
release_code() {
  local file=$1 epoch=$2 hex
  hex=$(openssl dgst -sha256 -hmac "netboot-android-v1:$epoch" -r "$file" | awk '{print $1}')
  [[ ${#hex} -eq 64 ]] || return 1
  printf '%s %s-%s-%s-%s-%s\n' "$hex" "${hex:0:4}" "${hex:4:4}" "${hex:8:4}" "${hex:12:4}" "${hex:16:4}"
}

epoch_to_iso() { date -u -d "@$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -r "$1" '+%Y-%m-%dT%H:%M:%SZ'; }

# The hard-coded trust data: vendor fingerprints, TLS pins, iPXE commit
trust_block() {
  local file=$1
  sed -n -e '/^DEFAULT_IPXE_COMMIT=/p' \
         -e '/^vendor_fpr() {/,/^}/p' \
         -e '/^pin_snapshot() {/,/^}/p' "$file"
}

release_stamp() {
  local when=${1:-} epoch line code
  [[ -n $when ]] || die "Usage: $0 release-stamp TIME   (UTC, for example 2026-10-09T18:00:00Z)"
  need openssl
  epoch=$(date -u -d "$when" +%s 2>/dev/null) || die "Cannot parse time '$when'. Use a form like 2026-10-09T18:00:00Z"
  [[ -w $SELF ]] || die "Cannot write $SELF"

  line=$(grep -n '^RELEASE_TIME=' "$SELF" | head -n1 | cut -d: -f1)
  [[ -n $line ]] || die "No RELEASE_TIME line found in $SELF"
  sed -i "${line}s/^RELEASE_TIME=\"[0-9]*\"/RELEASE_TIME=\"$epoch\"/" "$SELF"
  grep -q "^RELEASE_TIME=\"$epoch\"" "$SELF" || die "Could not write RELEASE_TIME into $SELF"
  RELEASE_TIME=$epoch

  rc_out=$(release_code "$SELF" "$epoch") || die "Could not compute the release code"
  read -r _ code <<<"$rc_out"
  ok "RELEASE_TIME set to $epoch ($(epoch_to_iso "$epoch"))"
  [[ -n $(attest_fpr) ]] && self_sign

  local iso
  iso=$(epoch_to_iso "$epoch")
  echo
  box \
    "RELEASE CODE: $code" \
    "" \
    "Write this code down somewhere other than this device." \
    "Upload time: $iso"
  echo
  info "Commit and push with exactly this time:"
  printf '  GIT_AUTHOR_DATE=%s GIT_COMMITTER_DATE=%s git commit -am "Release %s"\n' "$iso" "$iso" "$iso"
  printf '  git push origin %s\n\n' "$UPSTREAM_BRANCH"
  info "Then, on any device: $0 verify-upstream   (optionally EXPECT_CODE=$code)"
}

verify_upstream() {
  need git; need openssl
  [[ -n $RELEASE_TIME ]] || die "This script has no RELEASE_TIME. Run: $0 release-stamp TIME"

  local -a gopt=()
  case $UPSTREAM_REPO in
    https://github.com/*) git_pin_opts; gopt=("${GIT_PIN_OPTS[@]+"${GIT_PIN_OPTS[@]}"}") ;;
    *) [[ $ALLOW_UNPINNED == 1 ]] || die "UPSTREAM_REPO is not on github.com. Set ALLOW_UNPINNED=1 to use $UPSTREAM_REPO"
       warn "Using non-GitHub upstream $UPSTREAM_REPO (ALLOW_UNPINNED=1)" ;;
  esac

  local repo="$SRC_DIR/self.git"
  mkdir -p "$SRC_DIR"
  if [[ ! -d $repo ]]; then
    info "Cloning $UPSTREAM_REPO (pinned TLS)"
    git "${gopt[@]+"${gopt[@]}"}" clone --quiet --bare "$UPSTREAM_REPO" "$repo" || die "Clone failed (pin mismatch or network error)"
  fi
  git "${gopt[@]+"${gopt[@]}"}" -C "$repo" fetch --quiet --force "$UPSTREAM_REPO" \
    "+refs/heads/$UPSTREAM_BRANCH:refs/remotes/upstream/$UPSTREAM_BRANCH" \
    || die "Fetch of branch $UPSTREAM_BRANCH failed"

  local commit ctime up
  gl_out=$(git -C "$repo" log -1 --format='%H %ct' "upstream/$UPSTREAM_BRANCH" -- "$UPSTREAM_PATH") \
    || die "No commit touching $UPSTREAM_PATH on $UPSTREAM_BRANCH"
  read -r commit ctime <<<"$gl_out"
  up=$(mktemp)
  git -C "$repo" show "$commit:$UPSTREAM_PATH" > "$up" || { rm -f "$up"; die "Cannot read $UPSTREAM_PATH at $commit"; }
  info "Upstream: $UPSTREAM_BRANCH @ $commit, committed $(epoch_to_iso "$ctime")"

  if [[ $ctime != "$RELEASE_TIME" ]]; then
    rm -f "$up"
    audit "UPSTREAM TIME-MISMATCH commit=$commit upstream=$ctime local=$RELEASE_TIME"
    die "TIME MISMATCH. Upstream commit time $(epoch_to_iso "$ctime") is not this script's RELEASE_TIME $(epoch_to_iso "$RELEASE_TIME")."
  fi

  local lhex lcode uhex ucode
  rc_l=$(release_code "$SELF" "$RELEASE_TIME") || die "Could not hash $SELF"
  read -r lhex lcode <<<"$rc_l"
  rc_u=$(release_code "$up" "$ctime") || die "Could not hash the upstream copy"
  read -r uhex ucode <<<"$rc_u"

  local bad=0
  [[ $lhex == "$uhex" ]] || bad=1
  if [[ -n $EXPECT_CODE ]]; then
    local want=${EXPECT_CODE,,}
    [[ $want == "$ucode" || $want == "$uhex" ]] || { err "EXPECT_CODE $EXPECT_CODE does not match the upstream code $ucode"; bad=1; }
  fi

  if (( bad )); then
    err "This script is NOT the copy uploaded at $(epoch_to_iso "$ctime")"
    err "  local code    $lcode"
    err "  upstream code $ucode"
    local tb_up tb_self
    tb_up=$(mktemp); tb_self=$(mktemp)
    if [[ $lhex == "$uhex" ]]; then
      err "The local file matches upstream, but upstream is not the release you recorded."
    elif ! { trust_block "$up" > "$tb_up"; trust_block "$SELF" > "$tb_self"; diff "$tb_up" "$tb_self" >/dev/null; }; then
      err "Hard-coded trust data differs (upstream '<', local '>'):"
      diff "$tb_up" "$tb_self" >&2 || true
    else
      err "Trust data is identical; other lines differ."
    fi
    rm -f "$up" "$tb_up" "$tb_self"
    audit "UPSTREAM MISMATCH commit=$commit local=$lcode upstream=$ucode"
    die "Upstream verification FAILED"
  fi
  rm -f "$up"
  audit "UPSTREAM MATCH commit=$commit time=$ctime code=$ucode"
  echo
  box \
    "UPSTREAM MATCH" \
    "commit   $commit" \
    "uploaded $(epoch_to_iso "$ctime")" \
    "code     $ucode"
  echo
}

# =============================================================================
# iPXE: build from source with the trust anchor embedded
# =============================================================================
write_embed_script() {
  local out=$1 fb=$2
  local octet
  local -a octets=()
  [[ $HTTP_PORT =~ ^[0-9]{1,5}$ ]] && (( 10#$HTTP_PORT >= 1 && 10#$HTTP_PORT <= 65535 )) \
    || die "$E_USAGE" "HTTP_PORT must be an integer from 1 through 65535 before building iPXE."
  if [[ -n $fb ]]; then
    [[ $fb =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] \
      || die "$E_USAGE" "FALLBACK_SERVER must be a plain IPv4 address."
    IFS=. read -r -a octets <<<"$fb"
    for octet in "${octets[@]}"; do
      (( 10#$octet <= 255 )) || die "$E_USAGE" "FALLBACK_SERVER contains an invalid IPv4 octet."
    done
  fi
  {
    cat <<'EOF'
#!ipxe
echo netboot-android: verified boot chain
set tries:int32 0
:retry_dhcp
dhcp && goto got_net || echo DHCP attempt failed
inc tries
iseq ${tries} 4 && goto fail || echo Retrying DHCP
sleep 2
goto retry_dhcp
:got_net
imgtrust --permanent
set srv ${proxydhcp/next-server}
isset ${srv} || set srv ${next-server}
iseq ${srv} 0.0.0.0 && clear srv || echo
EOF
    if [[ -n $fb ]]; then
      printf 'isset ${srv} || set srv %s\n' "$fb"
    fi
    cat <<'EOF'
isset ${srv} || goto fail
echo Boot server: ${srv}
EOF
    printf 'set base http://${srv}:%s\n' "$HTTP_PORT"
    cat <<'EOF'
imgfetch --name stage2 ${base}/boot.ipxe || goto fail
imgverify stage2 ${base}/boot.ipxe.sig || goto fail
imgexec stage2 || goto fail
:fail
echo Verified boot FAILED. Refusing to run anything unsigned.
shell
EOF
  } > "$out"
}

# Self-validation: the CA's SHA-256 fingerprint should appear inside the EFI binary
check_ca_embedded() {
  local bin=$1 ca=$2 fp
  fp=$(ca_fpr_hex "$ca") || return 1
  write_libs
  if "$PYTHON" "$LIB/findbytes.py" "$bin" "$fp"; then
    ok "Trust anchor found inside $(basename "$bin")"
  elif [[ ${3:-} == strict ]]; then
    err "$(basename "$bin") does not contain your certificate."
    return 1
  else
    warn "Could not confirm the trust anchor inside $(basename "$bin"). If it is missing, every boot will fail closed at imgverify."
  fi
}

# =============================================================================
# On-phone cross-compiler: a small Debian environment (proot-distro) holds an
# x86_64 compiler that runs on the phone's arm64 CPU. Everything stays on this
# device. The guest can only see the iPXE source folder, never your keys.
# =============================================================================
xbox_exec() {   # xbox_exec BINDDIR command args...
  local bind=$1; shift
  proot-distro login "$XBOX_NAME" --shared-tmp --bind "$bind:$bind" -- "$@"
}

xbox_ready() {
  command -v proot-distro >/dev/null 2>&1 || return 1
  mkdir -p "$SRC_DIR"
  xbox_exec "$SRC_DIR" x86_64-linux-gnu-gcc -dumpmachine 2>/dev/null | grep -q '^x86_64-linux-gnu'
}

xbox_setup() {
  (( IS_TERMUX )) || die "$E_ENV" "This helper is for Termux on a phone. On a normal Linux computer just run: $0 build-ipxe"
  [[ $TARGET_ARCH == x86_64 ]] || die "$E_USAGE" "The on-phone compiler is for x86_64 PCs. An arm64 PC can be built natively on this phone."
  info "Setting up a small Debian environment with an x86_64 compiler (about 600 MB, 5-15 minutes)"
  command -v proot-distro >/dev/null 2>&1 || pkg install -y proot-distro || die "$E_ENV" "Could not install proot-distro. Try: pkg install proot-distro"
  if ! proot-distro login "$XBOX_NAME" -- true >/dev/null 2>&1; then
    proot-distro install "$XBOX_NAME" || die "$E_NET" "Could not download the Debian environment. Check your internet and run this again; it resumes."
  fi
  mkdir -p "$SRC_DIR"
  xbox_exec "$SRC_DIR" bash -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update &&
    apt-get install -y --no-install-recommends build-essential make perl git liblzma-dev binutils-x86-64-linux-gnu &&
    { apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu ||
      { v=$(apt-cache search --names-only "^gcc-[0-9]+-x86-64-linux-gnu$" | sort -V | tail -n1 | cut -d" " -f1) &&
        [ -n "$v" ] && apt-get install -y --no-install-recommends "$v" &&
        ln -sf "x86_64-linux-gnu-gcc-${v#gcc-}" /usr/local/bin/x86_64-linux-gnu-gcc; }; }
  ' || die "$E_ENV" "Installing the compiler inside the Debian environment failed. Run the same command again."
  xbox_ready || die "$E_ENV" "The Debian environment is installed but the x86_64 compiler does not answer. Run: $0 ipxe-phone"
  ok "The on-phone x86_64 compiler is ready"
}

build_ipxe() {
  need git; need make; need perl
  [[ -n $PYTHON ]] || die "python3 is required. Run: $0 deps"
  [[ ${#IPXE_COMMIT} -eq 40 ]] || die "IPXE_COMMIT must be a full 40-character commit hash"

  local ca=${TRUST_CA:-$ATTEST/ca.crt}
  if [[ $VERIFIED_BOOT == 1 ]]; then
    [[ -s $ca ]] || die "No CA at $ca. Run: $0 attest-init (or set TRUST_CA when building on another machine)"
  fi

  # Native builds only, unless a cross compiler prefix is given
  local native=0
  case "$HOST_ARCH:$TARGET_ARCH" in
    x86_64:x86_64|aarch64:arm64|arm64:arm64) native=1 ;;
  esac
  local xin="" ca_use="" embed_use=""
  local -a runner=()
  if (( ! native )) && [[ -z $IPXE_CROSS ]]; then
    if [[ $TARGET_ARCH == x86_64 ]] && have_cross_gcc; then
      IPXE_CROSS=x86_64-linux-gnu-
      info "Using the x86_64 cross-compiler found on this system"
    elif (( IS_TERMUX )) && [[ $TARGET_ARCH == x86_64 ]] && xbox_ready; then
      IPXE_CROSS=x86_64-linux-gnu-
      xin="$SRC_DIR/xin"
      runner=(xbox_exec "$SRC_DIR")
      info "Cross-compiling for $TARGET_ARCH inside the on-phone Debian environment (everything stays on this device)"
    elif (( IS_TERMUX )) && [[ $TARGET_ARCH == x86_64 ]]; then
      die "$E_ENV" "This phone is $HOST_ARCH and the PC is $TARGET_ARCH. Set up the on-phone compiler once with: $0 ipxe-phone"
    else
      die "$E_ENV" "This device is $HOST_ARCH and the target is $TARGET_ARCH, so it cannot compile the loader. Build it on a $TARGET_ARCH Linux computer you control and copy it back with: $0 import-ipxe DIR (the guide shows the steps)."
    fi
  fi

  git_pin_opts
  local -a gopt=("${GIT_PIN_OPTS[@]+"${GIT_PIN_OPTS[@]}"}")

  local src="$SRC_DIR/ipxe"
  mkdir -p "$SRC_DIR"
  if [[ ! -d $src/.git ]]; then
    info "Cloning iPXE (pinned TLS)"
    git "${gopt[@]+"${gopt[@]}"}" clone --quiet "$IPXE_REPO" "$src" || die "Clone failed (pin mismatch or network error)"
  fi
  git "${gopt[@]+"${gopt[@]}"}" -C "$src" fetch --quiet origin || die "Fetch failed"
  git -C "$src" checkout --quiet --detach "$IPXE_COMMIT" || die "Commit $IPXE_COMMIT not found"
  local head
  head=$(git -C "$src" rev-parse HEAD)
  [[ $head == "$IPXE_COMMIT" ]] || die "Checkout landed on $head, not $IPXE_COMMIT"
  ok "iPXE source at $head ($(git -C "$src" log -1 --format='%cd %an: %s' --date=short))"

  mkdir -p "$src/src/config/local"
  printf '/* netboot-android */\n#define IMAGE_TRUST_CMD\n#define DOWNLOAD_PROTO_HTTP\n' > "$src/src/config/local/general.h"

  local fb=$FALLBACK_SERVER
  if [[ -z $fb ]]; then
    fb=$( (resolve_network >/dev/null 2>&1 && printf '%s' "$PHONE_IP") || true )
  fi
  local embed="$STATE/embed.ipxe"
  mkdir -p "$STATE"

  local -a mopts=()
  if [[ $VERIFIED_BOOT == 1 ]]; then
    write_embed_script "$embed" "$fb"
    ca_use=$ca; embed_use=$embed
    if [[ -n $xin ]]; then   # the guest sees only $SRC_DIR, so stage the two public inputs there
      mkdir -p "$xin"; cp -f "$ca" "$xin/ca.crt"; cp -f "$embed" "$xin/embed.ipxe"
      ca_use="$xin/ca.crt"; embed_use="$xin/embed.ipxe"
    fi
    mopts=(TRUST="$ca_use" EMBED="$embed_use")
    info "Embedded script fallback server: ${fb:-none (uses DHCP next-server)}"
  fi
  [[ -n $IPXE_CROSS ]] && mopts+=(CROSS="$IPXE_CROSS")
  local cc=$IPXE_CC
  if [[ -z $cc ]]; then
    if command -v gcc >/dev/null 2>&1; then cc=gcc; else cc=clang; fi
  fi
  [[ -z $IPXE_CROSS ]] && mopts+=(CC="$cc")

  local -a targets
  if [[ $TARGET_ARCH == x86_64 ]]; then
    targets=(bin-x86_64-efi/ipxe.efi bin/undionly.kpxe)
  else
    targets=(bin-arm64-efi/ipxe.efi)
  fi

  info "Building ${targets[*]} (several minutes)"
  "${runner[@]+"${runner[@]}"}" make -C "$src/src" clean >/dev/null 2>&1 || true
  "${runner[@]+"${runner[@]}"}" make -C "$src/src" -j"$(nproc_n)" "${mopts[@]}" "${targets[@]}" \
    || die "iPXE build failed. See the messages above. If you are on a phone, run: $0 ipxe-phone to repair the compiler setup, or import a loader built on a computer you control."

  mkdir -p "$TFTP"
  if [[ $TARGET_ARCH == x86_64 ]]; then
    cp "$src/src/bin-x86_64-efi/ipxe.efi" "$TFTP/ipxe.efi"
    cp "$src/src/bin/undionly.kpxe" "$TFTP/undionly.kpxe"
  else
    cp "$src/src/bin-arm64-efi/ipxe.efi" "$TFTP/ipxe-arm64.efi"
  fi

  local efi
  efi="$TFTP/$(ipxe_files_for_arch | head -n1)"
  [[ $VERIFIED_BOOT == 1 ]] && check_ca_embedded "$efi" "$ca"

  {
    echo "commit=$head"
    echo "built=$(now_iso)"
    echo "host=$(uname -srm)"
    echo "verified_boot=$VERIFIED_BOOT"
    [[ $VERIFIED_BOOT == 1 ]] && echo "ca_sha256=$(ca_fpr_hex "$ca")"
    echo "fallback_server=${fb:-none}"
    echo "http_port=$HTTP_PORT"
    local f
    for f in $(ipxe_files_for_arch); do echo "file=$f sha256=$(sha256_of "$TFTP/$f")"; done
  } > "$IPXE_BUILT"
  ok "iPXE installed to $TFTP (record: $IPXE_BUILT)"
}

# =============================================================================
# iPXE built in the cloud (for a phone whose CPU differs from the PC's)
# =============================================================================
upstream_slug() {   # https://github.com/Owner/Repo.git -> Owner/Repo
  local u=${UPSTREAM_REPO%.git}
  printf '%s' "${u#*github.com/}"
}

loader_pin_path() { printf '%s/loader-%s.pin' "$STATE" "$TARGET_ARCH"; }
pin_get() { sed -n "s/^$1=//p" "$(loader_pin_path)" 2>/dev/null | head -n1; }
curl_api() { # curl_api URL  (JSON from GitHub; honours IPXE_CURL_OPTS so tests can use a local server)
  # shellcheck disable=SC2086
  curl -fsS $IPXE_CURL_OPTS --connect-timeout 20 --max-time 60 -H 'Accept: application/vnd.github+json' "$1"
}
json_get() { "$PYTHON" -I -c '
import json, sys
d = json.load(sys.stdin)
for part in sys.argv[1].split("."):
    d = d[int(part)] if isinstance(d, list) else d.get(part, "")
print(d if d is not None else "")
' "$1"; }

ipxe_request() {
  [[ -s $ATTEST/ca.crt ]] || die "$E_ENV" "Your boot certificate does not exist yet. Run the guide first (it creates your keys)."
  local b64 slug fp url
  b64=$(base64 < "$ATTEST/ca.crt" | tr -d '\n')
  slug=$(upstream_slug)
  fp=$(openssl x509 -in "$ATTEST/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)
  url="https://github.com/$slug/actions/workflows/build-ipxe.yml"
  printf '%s\n' "$b64" | atomic_write "$HOME/ipxe-request.txt"
  local copied=0
  if command -v termux-clipboard-set >/dev/null 2>&1 && printf '%s' "$b64" | termux-clipboard-set 2>/dev/null; then copied=1; fi
  echo
  box \
    "ONE-TIME LOADER BUILD ON GITHUB (about 5 minutes)" \
    "" \
    "1. Open the page below and sign in to GitHub." \
    "2. Tap 'Run workflow'." \
    "3. In the first box, paste the certificate text" \
    "   $( ((copied)) && echo "(already copied for you)" || echo "(saved in ~/ipxe-request.txt)" )" \
    "4. Choose the PC's CPU (x86_64 for most PCs) and tap 'Run workflow'." \
    "5. When the run turns green, come back here."
  echo
  say "${C_BOLD}The page:${C_RESET}"
  say "$url"
  echo
  hint "No 'Run workflow' button? GitHub only shows it for workflows on your default branch: merge this branch to main first."
  hint "The text is only your PUBLIC certificate. Your private key never leaves this device."
  hint "Certificate fingerprint: ${fp:0:47}..."
  if (( ! copied )); then
    echo
    say "The certificate text (long line):"
    printf '%s\n' "$b64"
  fi
}

# Does GitHub's signed provenance say these files came from this repo's build workflow?
# Result in LOADER_ATTEST: yes | no (verification ran and FAILED) | skipped (gh missing or not logged in)
LOADER_ATTEST="skipped"
loader_attest() {   # loader_attest DIR
  local dir=$1 slug f
  LOADER_ATTEST="skipped"
  command -v gh >/dev/null 2>&1 || return 0
  gh auth status >/dev/null 2>&1 || return 0
  slug=$(upstream_slug)
  for f in "$dir"/*.efi "$dir"/*.kpxe; do
    [[ -f $f ]] || continue
    if ! gh attestation verify "$f" --repo "$slug" --signer-workflow "$slug/.github/workflows/build-ipxe.yml" >/dev/null 2>&1; then
      LOADER_ATTEST="no"; return 0
    fi
  done
  LOADER_ATTEST="yes"
}

loader_pin_matches() {   # the files in TFTP are exactly the ones you approved
  local pin line name want
  pin=$(loader_pin_path)
  [[ -s $pin ]] || return 1
  gpg_verify_file "$pin" || return 1
  while IFS= read -r line; do
    [[ $line == file=* ]] || continue
    name=${line#file=}; name=${name%% *}; want=${line##*sha256=}
    [[ -s $TFTP/$name && $(sha256_of "$TFTP/$name") == "$want" ]] || return 1
  done < "$pin"
  return 0
}

ipxe_fetch() {
  need curl
  [[ -n $PYTHON ]] || die "$E_ENV" "python3 is required. Run: $0 deps"
  local mode=${1:-} slug tag lines name url dir f json pinned=0 relurl commit wfhash body fp
  slug=$(upstream_slug)
  mkdir -p "$STATE" "$DL"

  if [[ -s $(loader_pin_path) && $mode != new ]]; then
    gpg_verify_file "$(loader_pin_path)" || die "$E_INTEGRITY" "The saved loader approval failed its signature check. Not trusting it."
    pinned=1; tag=$(pin_get tag)
    info "Restoring the exact loader you approved ($tag)"
    relurl="$GITHUB_API_BASE/repos/$slug/releases/tags/$tag"
    json=$(curl_api "$relurl") || die "$E_NET" "Could not reach GitHub, or that build no longer exists. Check your internet."
  else
    if [[ $mode == new && -s $(loader_pin_path) ]]; then
      ask_yn "Replace the loader you approved earlier with a newer build?" n || { info "Kept the approved loader."; return 0; }
    fi
    info "Looking for a loader built for your certificate"
    json=$(curl_api "$GITHUB_API_BASE/repos/$slug/releases?per_page=30") \
      || die "$E_NET" "Could not reach GitHub. Check your internet and try again."
    fp=$(openssl x509 -in "$ATTEST/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)
    tag=$("$PYTHON" -I -c '
import json, sys
arch, want = sys.argv[1], sys.argv[2]
for rel in json.load(sys.stdin):
    t = rel.get("tag_name", "")
    if t.startswith("ipxe-" + arch + "-") and not rel.get("draft") and want in (rel.get("name") or ""):
        print(t); break
' "$TARGET_ARCH" "$fp" <<<"$json")
    if [[ -z $tag ]]; then
      err "No loader for THIS certificate and CPU ($TARGET_ARCH) has been built yet."
      next_step "run '$0 ipxe-request', follow the steps, wait for the green check, then run '$0 ipxe-fetch'."
      return 1
    fi
    json=$(curl_api "$GITHUB_API_BASE/repos/$slug/releases/tags/$tag") || die "$E_NET" "Could not read build $tag."
  fi
  ok "Using build $tag"

  lines=$("$PYTHON" -I -c '
import json, sys
for a in json.load(sys.stdin).get("assets", []):
    print(a["name"], a["browser_download_url"])
' <<<"$json")
  dir=$(mktemp -d "$DL/ipxe-cloud.XXXXXX")
  while read -r name url; do
    case "$name" in ipxe.efi|undionly.kpxe|ipxe-arm64.efi|SHA256SUMS) ;; *) continue ;; esac
    # shellcheck disable=SC2086
    curl -fsSL $IPXE_CURL_OPTS --connect-timeout 20 --max-time 600 -o "$dir/$name" "$url" \
      || { rm -rf "$dir"; die "$E_NET" "Download of $name failed. Try again."; }
  done <<<"$lines"
  [[ -s $dir/SHA256SUMS ]] || { rm -rf "$dir"; die "$E_INTEGRITY" "The build has no checksum list. Not using it."; }
  ( cd "$dir" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ) || { rm -rf "$dir"; die "$E_INTEGRITY" "Downloaded files do not match their checksums. Not using them."; }
  ok "Checksums match"
  f=$(ipxe_files_for_arch | head -n1)

  if (( pinned )); then
    # exactly the bytes you approved, or nothing
    while IFS= read -r line; do
      [[ $line == file=* ]] || continue
      name=${line#file=}; name=${name%% *}; want=${line##*sha256=}
      [[ -s $dir/$name && $(sha256_of "$dir/$name") == "$want" ]] \
        || { rm -rf "$dir"; die "$E_INTEGRITY" "$name is NOT the file you approved. The release was changed. Refusing to use it."; }
    done < "$(loader_pin_path)"
    ok "Matches the loader you approved"
  else
    # 1. the build must have run exactly the reviewed workflow file
    body=$(printf '%s' "$json" | json_get body)
    wfhash=$(sed -n 's/^workflow-sha256: *//p' <<<"$body" | head -n1)
    [[ $wfhash == "$WORKFLOW_SHA256" ]] \
      || { rm -rf "$dir"; die "$E_INTEGRITY" "This build did not run the reviewed workflow (hash mismatch). Not using it."; }
    commit=$(curl_api "$GITHUB_API_BASE/repos/$slug/git/ref/tags/$tag" | json_get object.sha) \
      || { rm -rf "$dir"; die "$E_NET" "Could not read which commit built $tag."; }
    # shellcheck disable=SC2086
    [[ $(curl -fsSL $IPXE_CURL_OPTS --connect-timeout 20 --max-time 60 "$GITHUB_RAW_BASE/$slug/$commit/.github/workflows/build-ipxe.yml" | sha256sum | cut -d' ' -f1) == "$WORKFLOW_SHA256" ]] \
      || { rm -rf "$dir"; die "$E_INTEGRITY" "The workflow file at commit ${commit:0:10} is not the reviewed one. Not using this build."; }
    ok "Built by the reviewed workflow (commit ${commit:0:10})"
    # 2. the loader must contain YOUR certificate
    check_ca_embedded "$dir/$f" "$ATTEST/ca.crt" strict \
      || { rm -rf "$dir"; die "$E_INTEGRITY" "The loader does not contain YOUR certificate, so it was refused. Run ipxe-request again and paste the right certificate."; }
    # 3. GitHub's signed provenance, when the GitHub CLI is set up
    loader_attest "$dir"
    case $LOADER_ATTEST in
      yes) ok "GitHub's signed build provenance verified" ;;
      no)
        if [[ $IPXE_ALLOW_UNATTESTED != 1 ]]; then
          rm -rf "$dir"; die "$E_INTEGRITY" "GitHub's signed provenance does NOT match these files. They were not built by the workflow. Refusing."
        fi
        warn "Provenance check failed but IPXE_ALLOW_UNATTESTED=1 is set." ;;
      *) warn "Build provenance was NOT checked (GitHub CLI missing or not logged in)."
         hint "Stronger: pkg install gh && gh auth login, then run ipxe-fetch again." ;;
    esac
    echo
    box \
      "APPROVE THIS LOADER (one time)" \
      "" \
      "Build : $tag" \
      "Commit: ${commit:0:40}" \
      "Cert  : yours (checked inside the file)" \
      "Proof : provenance $LOADER_ATTEST (yes = verified, skipped = not checked)" \
      "" \
      "Once approved, this exact file is pinned. From now on the script" \
      "only ever restores THIS file and refuses any different one."
    echo
    if [[ $ASSUME_YES == 1 && $IPXE_CLOUD_OK != 1 ]]; then
      rm -rf "$dir"; die "$E_USAGE" "Approval needs a human. Run it yourself, or set IPXE_CLOUD_OK=1 knowingly."
    fi
    ask_yn "Approve and pin this loader?" "$([[ $LOADER_ATTEST == yes ]] && echo y || echo n)" \
      || { rm -rf "$dir"; info "Not approved. Nothing was installed."; return 1; }
  fi

  # the files verified above are the ones installed
  ( IMPORT_KEEP_PIN=1; import_ipxe "$dir" ) || { rm -rf "$dir"; die "$E_INTEGRITY" "Import refused the files."; }
  { echo "source=cloud:$tag"; echo "fetched=$(now_iso)"; } >> "$IPXE_BUILT"
  if (( ! pinned )); then
    {
      echo "tag=$tag"; echo "arch=$TARGET_ARCH"; echo "workflow_sha256=$WORKFLOW_SHA256"
      echo "commit=$commit"; echo "attested=$LOADER_ATTEST"; echo "approved=$(now_iso)"
      for name in $(ipxe_files_for_arch); do echo "file=$name sha256=$(sha256_of "$TFTP/$name")"; done
    } | atomic_write "$(loader_pin_path)"
    rm -f "$(loader_pin_path).asc"
    gpg_sign_file "$(loader_pin_path)" || warn "Could not sign the approval record (attestation key missing?)."
    ok "Approved and pinned. This is now the only cloud loader the script will use."
  fi
  rm -rf "$dir"
  ok "Loader installed ($f)."
}

ipxe_cloud() {   # one-time GitHub build, then pinned forever
  if [[ -s $(loader_pin_path) ]]; then
    ok "You already approved a GitHub-built loader. Restoring exactly that one."
    ipxe_fetch; return
  fi
  echo
  box \
    "ONE-TIME GITHUB BUILD: WHAT IS CHECKED, WHAT IS NOT" \
    "" \
    "Checked: the build ran the exact workflow file you can read in" \
    "your repo (hash pinned in this script), the loader contains YOUR" \
    "certificate, checksums match, and (with the GitHub CLI set up)" \
    "GitHub's signed provenance matches. Then that one file is pinned." \
    "" \
    "Still trusted: GitHub's build servers for that single run." \
    "A loader built on a computer you control avoids even that."
  echo
  ask_yn "Do the one-time GitHub build?" y || { info "OK. Other routes: $0 ipxe-phone, or build on a computer you control."; return 0; }
  ipxe_request
  local a
  while :; do
    read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Press Enter once the run is green (or type s to skip, q to quit): " a || a=s
    case "${a,,}" in
      q) exit 0 ;;
      s) warn "Skipped. Later: $0 ipxe-fetch"; return 0 ;;
    esac
    if ( ipxe_fetch ); then return 0; fi
    warn "Not ready yet. A run takes about 5 minutes; check the Actions page, then press Enter again."
  done
}

import_ipxe() {
  local dir=${1:-} f n=0 first
  [[ -n $dir && -d $dir ]] || die "Usage: $0 import-ipxe DIR   (DIR holds ipxe.efi / undionly.kpxe / ipxe-arm64.efi)"
  for f in $(ipxe_files_for_arch); do
    if [[ -s $dir/$f ]]; then
      head -c 2 "$dir/$f" | grep -q 'MZ' || [[ $f == *.kpxe ]] || die "$f is not a PE/EFI binary"
      n=$((n+1))
      info "Candidate $f SHA-256: $(sha256_of "$dir/$f")"
    else
      warn "Missing $dir/$f"
    fi
  done
  (( n )) || die "No iPXE binaries found in $dir"

  if [[ $VERIFIED_BOOT == 1 ]]; then
    [[ -s $ATTEST/ca.crt ]] || die "Run: $0 attest-init first"
    first=$(ipxe_files_for_arch | head -n1)
    [[ -s $dir/$first ]] || die "$first is required for verified boot."
    check_ca_embedded "$dir/$first" "$ATTEST/ca.crt"
    if [[ ${IMPORT_KEEP_PIN:-0} != 1 ]]; then
      warn "An embedded CA match is not proof of source or safe behavior. Imported iPXE code will execute on the target computer."
      ask_yn "Trust and stage these externally built iPXE binaries?" n || die "$E_USAGE" "Import declined; no loader files were copied."
    fi
  else
    warn "VERIFIED_BOOT=0: imported binaries are unsigned and unverified."
    if [[ ${IMPORT_KEEP_PIN:-0} != 1 ]]; then
      ask_yn "Stage these unverified iPXE binaries anyway?" n || die "$E_USAGE" "Import declined; no loader files were copied."
    fi
  fi

  mkdir -p "$TFTP" "$STATE"
  for f in $(ipxe_files_for_arch); do
    if [[ -s $dir/$f ]]; then
      cp "$dir/$f" "$TFTP/$f"
      ok "Imported $f ($(sha256_of "$TFTP/$f"))"
    fi
  done
  if [[ $VERIFIED_BOOT == 1 ]]; then
    check_ca_embedded "$TFTP/$first" "$ATTEST/ca.crt"
  fi
  if [[ ${IMPORT_KEEP_PIN:-0} != 1 && -s $(loader_pin_path) ]]; then
    rm -f "$(loader_pin_path)" "$(loader_pin_path).asc"
    info "Your earlier GitHub-loader approval was cleared because you imported a different loader."
  fi
  {
    echo "commit=imported"
    echo "source_dir=$dir"
    echo "imported=$(now_iso)"
    echo "verified_boot=$VERIFIED_BOOT"
    [[ $VERIFIED_BOOT == 1 ]] && echo "ca_sha256=$(ca_fpr_hex)"
    for f in $(ipxe_files_for_arch); do
      [[ -s $TFTP/$f ]] && echo "file=$f sha256=$(sha256_of "$TFTP/$f")"
    done
  } > "$IPXE_BUILT"
}

# =============================================================================
# Fetch and verify the ISO
# =============================================================================
# =============================================================================
# Ubuntu's own signed boot files (shim + grub). No compiling, works with Secure Boot on or off.
# The PC's firmware verifies shim (Microsoft-signed), shim verifies grub and the kernel (Canonical-signed).
# =============================================================================
ubuntu_suite() { case $DISTRO in ubuntu) echo resolute ;; ubuntu24) echo noble ;; *) return 1 ;; esac; }

# Verifies a clearsigned InRelease against Ubuntu's archive keys; prints the signed text to OUT
archive_release_verify() {   # archive_release_verify HOMEDIR INRELEASE OUT
  local home=$1 in=$2 out=$3 st fpr ok=0
  st=$(mktemp)
  gpg --homedir "$home" --batch --no-tty --yes --status-file "$st" --output "$out" --decrypt "$in" >/dev/null 2>&1 || true
  if ! grep -qE '^\[GNUPG:\] (BADSIG|EXPKEYSIG|REVKEYSIG|ERRSIG) ' "$st"; then
    for fpr in $UBUNTU_ARCHIVE_FPRS; do
      if awk -v f="$fpr" '$2=="VALIDSIG" && $NF==f {found=1} END{exit !found}' "$st"; then ok=1; fi
    done
  fi
  rm -f "$st"
  (( ok )) && [[ -s $out ]]
}

# hash of FILE as listed in a verified Release text (SHA256 section)
release_hash() {   # release_hash RELEASE_TEXT PATH
  awk -v want="$2" '
    /^SHA256:/ {in256=1; next}
    /^[A-Za-z0-9-]+:/ {in256=0}
    in256 && $3==want {print $1; exit}' "$1"
}

# Prints "version filename sha256" of PKG in a Packages file
packages_entry() {   # packages_entry PACKAGES_FILE PKG
  awk -v pkg="$2" 'BEGIN{RS="";FS="\n"}
    { name=""; ver=""; fn=""; sum="";
      for(i=1;i<=NF;i++){ if($i ~ /^Package: /){name=substr($i,10)} else if($i ~ /^Version: /){ver=substr($i,10)}
                          else if($i ~ /^Filename: /){fn=substr($i,11)} else if($i ~ /^SHA256: /){sum=substr($i,9)} }
      if(name==pkg) print ver, fn, sum }' "$1"
}

shim_fetch() {
  shim_supported || die "$E_USAGE" "Ubuntu's signed boot files are available for Ubuntu on x86_64 PCs only."
  need gpg; need curl; need bsdtar; need xz; need sha256sum
  local suite work home keyf pkg pocket relf relt ph pf best ver fn sum debdir
  suite=$(ubuntu_suite)
  work=$(mktemp -d); chmod 700 "$work"; home="$work/gnupg"; mkdir -p "$home"; chmod 700 "$home"
  mkdir -p "$TFTP/grub" "$STATE"

  info "Getting Ubuntu's archive signing key from the ubuntu-keyring package"
  keyf="$work/archive-keyring.gpg"
  fetch_key_source "deb:$UBUNTU_ARCHIVE/pool/main/u/ubuntu-keyring/|ubuntu-keyring|usr/share/keyrings/ubuntu-archive-keyring.gpg" "$keyf" \
    || { rm -rf "$work"; die "$E_NET" "Could not get Ubuntu's archive keyring. Check your internet and run again."; }
  gpg --homedir "$home" --batch --no-tty --quiet --import "$keyf" 2>/dev/null || true
  local have=0 fpr
  for fpr in $UBUNTU_ARCHIVE_FPRS; do gpg --homedir "$home" --batch --list-keys "$fpr" >/dev/null 2>&1 && have=1; done
  (( have )) || { rm -rf "$work"; die "$E_INTEGRITY" "The keyring does not contain Ubuntu's archive signing keys. Refusing."; }

  declare -A got_ver=() got_fn=() got_sum=()
  for pkg in shim-signed grub-efi-amd64-signed; do got_ver[$pkg]=""; done
  for pocket in "$suite" "$suite-updates" "$suite-security"; do
    relf="$work/InRelease.$pocket"; relt="$work/Release.$pocket"
    vfetch "$UBUNTU_ARCHIVE/dists/$pocket/InRelease" "$relf" protected || { warn "Could not read $pocket; skipping it"; continue; }
    archive_release_verify "$home" "$relf" "$relt" \
      || { rm -rf "$work"; die "$E_INTEGRITY" "The signature on Ubuntu's $pocket release file did not verify. Refusing."; }
    ph="$work/Packages.$pocket.xz"
    vfetch "$UBUNTU_ARCHIVE/dists/$pocket/main/binary-amd64/Packages.xz" "$ph" protected || { warn "No package list for $pocket"; continue; }
    sum=$(release_hash "$relt" main/binary-amd64/Packages.xz)
    [[ -n $sum && $(sha256sum "$ph" | cut -d' ' -f1) == "$sum" ]] \
      || { rm -rf "$work"; die "$E_INTEGRITY" "The package list for $pocket does not match Ubuntu's signed release file. Refusing."; }
    pf="$work/Packages.$pocket"; xz -dc "$ph" > "$pf" || { rm -rf "$work"; die "$E_ENV" "Could not unpack the package list (is xz installed?)"; }
    for pkg in shim-signed grub-efi-amd64-signed; do
      best=$(packages_entry "$pf" "$pkg" | head -n1)
      [[ -n $best ]] || continue
      read -r ver fn sum <<<"$best"
      if [[ -z ${got_ver[$pkg]} || $(printf '%s\n%s\n' "${got_ver[$pkg]}" "$ver" | sort -V | tail -n1) == "$ver" ]]; then
        got_ver[$pkg]=$ver; got_fn[$pkg]=$fn; got_sum[$pkg]=$sum
      fi
    done
  done
  for pkg in shim-signed grub-efi-amd64-signed; do
    [[ -n ${got_ver[$pkg]} ]] || { rm -rf "$work"; die "$E_ENV" "Ubuntu's archive has no $pkg for $suite."; }
    ok "$pkg ${got_ver[$pkg]} (listed in Ubuntu's signed package list)"
  done

  debdir="$work/debs"; mkdir -p "$debdir"
  for pkg in shim-signed grub-efi-amd64-signed; do
    vfetch "$UBUNTU_ARCHIVE/${got_fn[$pkg]}" "$debdir/$pkg.deb" protected \
      || { rm -rf "$work"; die "$E_NET" "Download of $pkg failed. Try again."; }
    [[ $(sha256sum "$debdir/$pkg.deb" | cut -d' ' -f1) == "${got_sum[$pkg]}" ]] \
      || { rm -rf "$work"; die "$E_INTEGRITY" "$pkg does not match the checksum in Ubuntu's signed package list. Refusing."; }
  done
  ok "Both packages match Ubuntu's signed package list"

  deb_extract_member "$debdir/shim-signed.deb" usr/lib/shim/shimx64.efi.signed.latest "$work/shimx64.efi" \
    && deb_extract_member "$debdir/shim-signed.deb" usr/lib/shim/mmx64.efi "$work/mmx64.efi" \
    && deb_extract_member "$debdir/grub-efi-amd64-signed.deb" usr/lib/grub/x86_64-efi-signed/grubnetx64.efi.signed "$work/grubx64.efi" \
    || { rm -rf "$work"; die "$E_ENV" "Could not find the boot files inside the packages (Ubuntu may have changed the layout)."; }
  local f
  for f in shimx64.efi mmx64.efi grubx64.efi; do
    head -c 2 "$work/$f" | grep -q 'MZ' || { rm -rf "$work"; die "$E_INTEGRITY" "$f is not a UEFI program. Refusing."; }
  done
  for f in shimx64.efi mmx64.efi grubx64.efi; do sync_file "$work/$f"; mv -f "$work/$f" "$TFTP/$f"; done
  chmod a+r "$TFTP"/shimx64.efi "$TFTP"/mmx64.efi "$TFTP"/grubx64.efi
  {
    echo "suite=$suite"; echo "fetched=$(now_iso)"
    echo "shim-signed=${got_ver[shim-signed]}"; echo "grub-efi-amd64-signed=${got_ver[grub-efi-amd64-signed]}"
    for f in shimx64.efi mmx64.efi grubx64.efi; do echo "file=$f sha256=$(sha256_of "$TFTP/$f")"; done
  } | atomic_write "$STATE/shim-x86_64.built-from"
  rm -rf "$work"
  ok "Ubuntu's signed boot files are ready in $TFTP"
  hint "The PC's firmware checks shim (signed by Microsoft); shim checks grub and the kernel (signed by Canonical)."
}

shim_ready() { [[ -s $TFTP/shimx64.efi && -s $TFTP/grubx64.efi ]]; }

# grub reads this over TFTP. The kernel is signed by Canonical; Secure Boot refuses anything else.
write_grub_cfg() {
  local args; args=$(kernel_args)
  mkdir -p "$TFTP/grub"
  {
    echo "# netboot-android $SCRIPT_VERSION - generated $(now_iso)"
    echo "set default=0"
    echo "set timeout=3"
    echo "menuentry \"$P_LABEL (netboot-android)\" {"
    echo "  echo \"Loading the kernel from $PHONE_IP ...\""
    echo "  linux (http,$PHONE_IP:$HTTP_PORT)/$KERNEL_REL $args"
    echo "  echo \"Loading the initial RAM disk ...\""
    echo "  initrd (http,$PHONE_IP:$HTTP_PORT)/$INITRD_REL"
    echo "}"
  } | atomic_write "$TFTP/grub/grub.cfg"
}

# =============================================================================
# Reuse an earlier download instead of fetching it again
# =============================================================================
# Prints candidate files (complete images first), best first.
xdg_download_dir() {
  local value=${XDG_DOWNLOAD_DIR:-} cfg line
  if [[ -z $value && -r ${HOME:-}/.config/user-dirs.dirs ]]; then
    cfg=${HOME}/.config/user-dirs.dirs
    line=$(grep -m1 '^XDG_DOWNLOAD_DIR=' "$cfg" 2>/dev/null || true)
    value=${line#*=}
    value=${value#\"}; value=${value%\"}
    value=${value//\$HOME/${HOME:-}}
  fi
  [[ $value == /* ]] && printf '%s\n' "$value"
}

iso_candidates() {
  local d
  local -a dirs=("$ROOT" "$DL")
  [[ -n $ISO_FILE ]] && printf '%s\n' "$ISO_FILE"
  d=$(xdg_download_dir 2>/dev/null || true)
  [[ -n $d ]] && dirs+=("$d")
  if [[ ${PREFIX:-} == *com.termux* ]]; then
    dirs+=("${HOME:-}/storage/shared/Download" "${HOME:-}/Downloads")
  elif (( IS_ANDROID )); then
    [[ -n ${EXTERNAL_STORAGE:-} ]] && dirs+=("${EXTERNAL_STORAGE}/Download")
    dirs+=("${HOME:-}/Download" "${HOME:-}/Downloads")
  else
    dirs+=("${HOME:-}/Downloads" "${HOME:-}/Download")
  fi
  dirs+=("$PWD")
  local IFS=:; for d in $EXTRA_ISO_DIRS; do [[ -n $d ]] && dirs+=("$d"); done; unset IFS
  for d in "${dirs[@]}"; do
    [[ -d $d ]] || continue
    if [[ $DISTRO == windows || $DISTRO == win11 ]]; then
      find "$d" -maxdepth 2 -type f -iname '*.iso' 2>/dev/null || true
    else
      find "$d" -maxdepth 2 -type f \( -name "$ISO_NAME" -o -name "$ISO_NAME.part" \) 2>/dev/null || true
    fi
  done
}

# Puts an earlier download where fetch expects it. It is still fully verified afterwards;
# the original file is never modified or deleted.
adopt_existing_iso() {   # adopt_existing_iso REMOTE_BYTES
  local remote=${1:-0} cand size min norm digest
  [[ -s $ISO ]] && return 0
  min=$(( P_ISO_MB * 900000 ))         # about 90% of the expected size, when the server will not tell us
  norm=$(readlink -f "$ISO" 2>/dev/null || echo "$ISO")
  while IFS= read -r cand; do
    [[ -n $cand && -f $cand ]] || continue
    [[ $(readlink -f "$cand" 2>/dev/null || echo "$cand") == "$norm" || $cand == "$ISO.part" ]] && continue
    size=$(file_size "$cand")
    if [[ $cand == *.part ]]; then
      (( size > 1048576 )) || continue
      [[ -s $ISO.part ]] && continue
      if (( remote > 0 && size >= remote )); then continue; fi
      info "Found an unfinished download: $cand ($((size/1048576)) MB). Resuming from it."
      cp -f "$cand" "$ISO.part" || { rm -f "$ISO.part"; continue; }
      return 0
    fi
    if [[ $DISTRO == windows || $DISTRO == win11 ]]; then
      [[ $cand == "$ISO_FILE" || ${cand,,} == *.iso ]] || continue
      digest=$(sha256_of "$cand") || continue
      if [[ $digest != "$ISO_SHA256" ]]; then
        info "Ignoring $cand: it does not match the configured Windows SHA-256 pin."
        continue
      fi
    elif (( remote > 0 )); then
      (( size == remote )) || { info "Ignoring $cand: its size ($size) is not the expected $remote."; continue; }
    elif [[ -n $ISO_FILE && $(readlink -f "$cand" 2>/dev/null || echo "$cand") == "$(readlink -f "$ISO_FILE" 2>/dev/null || echo "$ISO_FILE")" ]]; then
      : # An explicitly selected local file is validated by its cryptographic checksum below.
    else
      (( size >= min )) || { info "Ignoring $cand: too small to be the full image."; continue; }
    fi
    info "Found an earlier download: $cand. Checking it instead of downloading again."
    if ln "$cand" "$ISO" 2>/dev/null; then :
    elif (( $(free_mb "$ROOT") > size / 1048576 + 256 )) && cp -f "$cand" "$ISO"; then :
    elif ln -sf "$(readlink -f "$cand")" "$ISO" 2>/dev/null; then
      warn "Not enough space for a second copy, so $ISO points at $cand. Keep that file in place."
    else
      continue
    fi
    return 0
  done <<<"$(iso_candidates)"
  return 1
}

windows_page_url() {
  case "$TARGET_ARCH" in
    x86_64) printf '%s\n' "https://www.microsoft.com/en-us/software-download/windows11" ;;
    *) die "$E_USAGE" "Automatic Windows ISO downloads are currently limited to Microsoft's x64 Windows 11 page." ;;
  esac
}

windows_manual_fallback() {
  local reason=${1:-"Microsoft's download service is unavailable"}
  err "$reason"
  say "No ISO was accepted or marked ready."
  say "For a manual download, use Microsoft's official page: $(windows_page_url)"
  say "Then run: $0 --distro windows --iso \"/path/to/the-downloaded-file.iso\" fetch"
  say "The script will compare the file's SHA-256 with Microsoft's published language hashes."
  say "A mismatch is rejected. For older Windows releases, supply a SHA-256 from a trusted Microsoft source."
}

windows_fetch_hash_table() {
  local host=www.microsoft.com page url rows
  [[ -n $PYTHON ]] || die "$E_ENV" "Python 3 is required to read Microsoft's checksum table. Run: $0 deps"
  mkdir -p "$DL"
  write_libs
  WIN_PAGE_URL=$(windows_page_url)
  page="$DL/windows11-${TARGET_ARCH}-official.html"
  if [[ -z $(pins_curl_arg "$host") ]]; then
    pins_refresh "$host" || die "$E_NET" "Could not validate Microsoft's certificate against Certificate Transparency."
  fi
  if ! (vfetch "$WIN_PAGE_URL" "$page" strict); then
    warn "The pinned Microsoft page could not be fetched; refreshing its public certificate pins once."
    pins_refresh "$host" || die "$E_NET" "Microsoft pin refresh failed. No checksum was trusted."
    rm -f "$page"
    (vfetch "$WIN_PAGE_URL" "$page" strict) || die "$E_NET" "Could not fetch Microsoft's official checksum page. Nothing was marked ready."
  fi
  rows=$("$PYTHON" "$LIB/windows_iso.py" hashes "$page") \
    || die "$E_INTEGRITY" "Microsoft's page did not contain a recognizable SHA-256 table. No ISO was trusted."
  [[ -n $rows ]] || die "$E_INTEGRITY" "Microsoft returned an empty checksum table."
  WIN_HASH_PAGE=$page
  WIN_HASH_ROWS=$rows
  WIN_PAGE_SHA256=$(sha256_of "$page") || die "$E_INTEGRITY" "Could not fingerprint Microsoft's checksum page."
  WIN_CHECKED_AT=$(now_iso)
}

windows_pin_load() {
  local pin="$STATE/windows-$TARGET_ARCH.vendor-pin" key value
  local rec_arch="" rec_lang="" rec_sha="" rec_page="" rec_page_sha="" rec_source=""
  [[ -s $pin && -s $pin.asc && -n $(attest_fpr) ]] || return 1
  if ! gpg_verify_file "$pin"; then
    warn "Saved Windows vendor-pin record has an invalid signature; it will not be trusted."
    return 1
  fi
  while IFS='=' read -r key value; do
    case "$key" in
      arch) rec_arch=$value ;;
      language) rec_lang=$value ;;
      sha256) rec_sha=${value,,} ;;
      page) rec_page=$value ;;
      page_sha256) rec_page_sha=${value,,} ;;
      checked_at) WIN_CHECKED_AT=$value ;;
      source) rec_source=$value ;;
    esac
  done < "$pin"
  [[ $rec_arch == "$TARGET_ARCH" && $rec_sha =~ ^[[:xdigit:]]{64}$ ]] || {
       warn "Saved Windows vendor-pin record is incomplete or for a different target; it will not be trusted."
       return 1
     }
  case "$rec_source" in
    microsoft-official-sha256)
      [[ $rec_page_sha =~ ^[[:xdigit:]]{64}$ \
         && $rec_page == "https://www.microsoft.com/en-us/software-download/windows11" \
         && -n $rec_lang ]] || {
           warn "Saved Microsoft checksum record is incomplete; it will not be trusted."
           return 1
         }
      ;;
    operator-supplied)
      [[ $rec_page == "operator-supplied" && $rec_page_sha == "none" \
         && $rec_lang == "operator-supplied" ]] || {
           warn "Saved operator checksum record is incomplete; it will not be trusted."
           return 1
         }
      ;;
    *)
      warn "Saved Windows checksum has an unknown source label; it will not be trusted."
      return 1
      ;;
  esac
  ISO_SHA256=$rec_sha
  WIN_PIN_SOURCE=$rec_source
  WIN_PIN_LANG=$rec_lang
  WIN_PAGE_SHA256=$rec_page_sha
  return 0
}

windows_pin_save() {
  local pin="$STATE/windows-$TARGET_ARCH.vendor-pin" tmp page_digest
  [[ $ISO_SHA256 =~ ^[[:xdigit:]]{64}$ && -n $WIN_PIN_LANG && -n $WIN_PAGE_URL ]] || return 1
  page_digest=${WIN_PAGE_SHA256:-}
  [[ $page_digest =~ ^[[:xdigit:]]{64}$ ]] || return 1
  mkdir -p "$STATE"
  tmp="$pin.tmp.$$"
  {
    printf 'version=1\n'
    printf 'arch=%s\n' "$TARGET_ARCH"
    printf 'language=%s\n' "$WIN_PIN_LANG"
    printf 'sha256=%s\n' "${ISO_SHA256,,}"
    printf 'source=microsoft-official-sha256\n'
    printf 'page=%s\n' "$WIN_PAGE_URL"
    printf 'page_sha256=%s\n' "$page_digest"
    printf 'checked_at=%s\n' "${WIN_CHECKED_AT:-unknown}"
  } > "$tmp" || return 1
  chmod 600 "$tmp"
  if [[ -z $(attest_fpr) ]] || ! gpg_sign_file "$tmp" || [[ ! -s $tmp.asc ]]; then
    rm -f "$tmp" "$tmp.asc"
    die "$E_INTEGRITY" "Could not sign Microsoft's checksum record. The ISO will not be accepted without durable, verifiable state."
  fi
  sync_file "$tmp" || { rm -f "$tmp" "$tmp.asc"; die "$E_ENV" "Could not save the checksum record safely."; }
  sync_file "$tmp.asc" || { rm -f "$tmp" "$tmp.asc"; die "$E_ENV" "Could not save the checksum signature safely."; }
  mv -f "$tmp" "$pin" && mv -f "$tmp.asc" "$pin.asc" || {
    rm -f "$tmp" "$tmp.asc"
    die "$E_ENV" "Could not commit the signed Windows checksum record."
  }
  chmod 600 "$pin" "$pin.asc"
  info "Saved Microsoft's checksum and language in a locally signed state record."
}

windows_operator_pin_save() {
  local pin="$STATE/windows-$TARGET_ARCH.vendor-pin" tmp
  [[ $ISO_SHA256 =~ ^[[:xdigit:]]{64}$ && -n $(attest_fpr) ]] \
    || die "$E_INTEGRITY" "An operator checksum cannot be saved without a valid SHA-256 and local signing key."
  mkdir -p "$STATE"
  tmp="$pin.tmp.$$"
  {
    printf 'version=1\n'
    printf 'arch=%s\n' "$TARGET_ARCH"
    printf 'language=operator-supplied\n'
    printf 'sha256=%s\n' "${ISO_SHA256,,}"
    printf 'source=operator-supplied\n'
    printf 'page=operator-supplied\n'
    printf 'page_sha256=none\n'
    printf 'checked_at=%s\n' "$(now_iso)"
  } > "$tmp" || die "$E_ENV" "Could not create the operator checksum record."
  chmod 600 "$tmp"
  if ! gpg_sign_file "$tmp" || [[ ! -s $tmp.asc ]]; then
    rm -f "$tmp" "$tmp.asc"
    die "$E_INTEGRITY" "Could not sign the operator checksum record."
  fi
  sync_file "$tmp" && sync_file "$tmp.asc" \
    || { rm -f "$tmp" "$tmp.asc"; die "$E_ENV" "Could not save the operator checksum record safely."; }
  mv -f "$tmp" "$pin" && mv -f "$tmp.asc" "$pin.asc" \
    || { rm -f "$tmp" "$tmp.asc"; die "$E_ENV" "Could not commit the signed operator checksum record."; }
  chmod 600 "$pin" "$pin.asc"
  WIN_PIN_SOURCE="operator-supplied"
  WIN_PIN_LANG="operator-supplied"
  info "Saved the explicitly supplied checksum in a locally signed record. This does not confirm its publisher."
}

windows_match_local_iso() {
  local file=$1 digest label expected
  [[ -s $file ]] || return 1
  digest=$(sha256_of "$file") || return 1
  while IFS=$'\t' read -r label expected; do
    [[ $expected =~ ^[[:xdigit:]]{64}$ ]] || continue
    if [[ ${digest,,} == "${expected,,}" ]]; then
      WIN_PIN_LANG=${label% 64-bit}
      ISO_SHA256=${expected,,}
      WIN_PIN_SOURCE="microsoft-official-sha256"
      windows_pin_save || true
      ok "Local Windows ISO matches Microsoft's published SHA-256 for $WIN_PIN_LANG."
      return 0
    fi
  done <<<"${WIN_HASH_ROWS:-}"
  return 1
}

windows_api_get() {
  local action=$1 query=$2 dest=$3 pins url code rc=0
  local host=www.microsoft.com
  if [[ -z ${WIN_SESSION_ID:-} ]]; then
    WIN_SESSION_ID=$("$PYTHON" -c 'import uuid; print(uuid.uuid4())') \
      || { WINDOWS_API_ERROR="Could not create a Microsoft download session ID"; return 1; }
  fi
  WINDOWS_API_ERROR=""
  pins=$(pins_curl_arg "$host")
  if [[ -z $pins ]]; then
    pins_refresh "$host" || { WINDOWS_API_ERROR="Microsoft certificate pin validation failed"; return 1; }
    pins=$(pins_curl_arg "$host")
  fi
  [[ -n $pins ]] || { WINDOWS_API_ERROR="No active Microsoft certificate pin"; return 1; }
  url="https://www.microsoft.com/software-download-connector/api/$action?profile=606624d44113&$query"
  code=$(curl -sS --proto '=https' --tlsv1.2 --pinnedpubkey "$pins" \
      --connect-timeout 20 --max-time 60 \
      -H 'Accept: application/json, text/javascript, */*; q=0.01' \
      -H 'X-Requested-With: XMLHttpRequest' \
      -H "Referer: $WIN_PAGE_URL" \
      -o "$dest.tmp" -w '%{http_code}' "$url") || rc=$?
  if (( rc != 0 )); then
    rm -f "$dest.tmp"
    WINDOWS_API_ERROR="Microsoft link lookup failed (curl error $rc)"
    return 1
  fi
  if [[ $code != 200 ]]; then
    rm -f "$dest.tmp"
    WINDOWS_API_ERROR="Microsoft link lookup returned HTTP $code"
    return 1
  fi
  mv -f "$dest.tmp" "$dest" || {
    rm -f "$dest.tmp"
    WINDOWS_API_ERROR="Could not save Microsoft's response"
    return 1
  }
  return 0
}

windows_language_skus() {
  local edition=$1 response="$DL/windows11-languages.json" rc=0
  windows_api_get getskuinformationbyproductedition \
    "ProductEditionId=$edition&SKU=undefined&friendlyFileName=undefined&Locale=en-us&sessionID=$WIN_SESSION_ID" \
    "$response" || { rm -f "$response"; return 1; }
  "$PYTHON" "$LIB/windows_iso.py" languages "$response" || rc=$?
  rm -f "$response"
  return "$rc"
}

windows_choose_language() {
  local rows line n=0 choice="" id lang label wanted=${WINDOWS_LANG:-}
  local -a sku_rows=()
  local edition
  edition=$("$PYTHON" "$LIB/windows_iso.py" edition "$WIN_HASH_PAGE" "$TARGET_ARCH") \
    || return 1
  rows=$(windows_language_skus "$edition") || return 1
  mapfile -t sku_rows <<<"$rows"
  (( ${#sku_rows[@]} > 0 )) || return 1
  if [[ -n $wanted ]]; then
    for line in "${sku_rows[@]}"; do
      IFS=$'\t' read -r id lang label <<<"$line"
      if [[ "${lang,,}" == "${wanted,,}" || "${label,,}" == "${wanted,,}" ]]; then
        choice=$line
        break
      fi
    done
    [[ -n $choice ]] || {
      WINDOWS_API_ERROR="WINDOWS_LANG '$wanted' did not match a Microsoft language code or name."
      return 1
    }
  else
    [[ -t 0 ]] || {
      WINDOWS_API_ERROR="Set WINDOWS_LANG to a Microsoft language name or code for a non-interactive download."
      return 1
    }
    say "Choose the language for the Windows installer (there is no automatic default):"
    for line in "${sku_rows[@]}"; do
      IFS=$'\t' read -r id lang label <<<"$line"
      n=$((n+1))
      printf '  %2d) %s (%s)\n' "$n" "$label" "$lang"
    done
    read -r -p "Language number: " n || return 1
    [[ $n =~ ^[1-9][0-9]{0,2}$ ]] && (( 10#$n <= ${#sku_rows[@]} )) || {
      WINDOWS_API_ERROR="A valid language number is required; no language was selected."
      return 1
    }
    choice=${sku_rows[10#$n-1]}
  fi
  IFS=$'\t' read -r WIN_API_SKU _ WIN_PIN_LANG <<<"$choice"
  ISO_SHA256=$("$PYTHON" "$LIB/windows_iso.py" match "$WIN_HASH_PAGE" "$WIN_PIN_LANG") || {
    WINDOWS_API_ERROR="Microsoft's selected language did not uniquely match its published checksum table."
    return 1
  }
  ISO_SHA256=${ISO_SHA256,,}
  WIN_PIN_SOURCE="microsoft-official-sha256"
  windows_pin_save || true
  ok "Selected $WIN_PIN_LANG; its expected SHA-256 came from Microsoft's page."
}

windows_resolve_download() {
  local sku=$WIN_API_SKU rows line id lang label wanted response uri host current_hash
  local edition
  [[ $WIN_PIN_SOURCE == microsoft-official-sha256 ]] || {
    WINDOWS_API_ERROR="An official Microsoft checksum is required before resolving a Windows download."
    windows_manual_fallback "$WINDOWS_API_ERROR"
    return 1
  }
  if [[ -z ${WIN_HASH_PAGE:-} ]]; then
    windows_fetch_hash_table || return 1
  fi
  current_hash=$("$PYTHON" "$LIB/windows_iso.py" match "$WIN_HASH_PAGE" "$WIN_PIN_LANG") || {
    WINDOWS_API_ERROR="The saved Windows language is not on Microsoft's current checksum page."
    windows_manual_fallback "$WINDOWS_API_ERROR"
    return 1
  }
  if [[ ${current_hash,,} != "${ISO_SHA256,,}" ]]; then
    WINDOWS_API_ERROR="Microsoft's current ISO hash for $WIN_PIN_LANG differs from the saved pin; refusing to download a different image."
    windows_manual_fallback "$WINDOWS_API_ERROR"
    return 1
  fi
  if [[ -z $sku ]]; then
    edition=$("$PYTHON" "$LIB/windows_iso.py" edition "$WIN_HASH_PAGE" "$TARGET_ARCH") \
      || { WINDOWS_API_ERROR="Microsoft's product edition could not be identified."; windows_manual_fallback "$WINDOWS_API_ERROR"; return 1; }
    rows=$(windows_language_skus "$edition") || {
      windows_manual_fallback "${WINDOWS_API_ERROR:-Microsoft did not provide language options.}"
      return 1
    }
    while IFS=$'\t' read -r id lang label; do
      if [[ "${label,,}" == "${WIN_PIN_LANG,,}" || "${lang,,}" == "${WIN_PIN_LANG,,}" ]]; then
        sku=$id
        break
      fi
    done <<<"$rows"
  fi
  [[ $sku =~ ^[0-9]+$ ]] || {
    WINDOWS_API_ERROR="Could not match the saved language to Microsoft's current download options."
    windows_manual_fallback "$WINDOWS_API_ERROR"
    return 1
  }
  response="$DL/windows11-download.json"
  windows_api_get GetProductDownloadLinksBySku \
    "ProductEditionId=undefined&SKU=$sku&friendlyFileName=undefined&Locale=en-us&sessionID=$WIN_SESSION_ID" \
    "$response" || {
      windows_manual_fallback "${WINDOWS_API_ERROR:-Microsoft did not return a download link.}"
      return 1
    }
  uri=$("$PYTHON" "$LIB/windows_iso.py" links "$response") || {
    rm -f "$response"
    WINDOWS_API_ERROR="Microsoft's response did not contain one trusted ISO link."
    windows_manual_fallback "$WINDOWS_API_ERROR"
    return 1
  }
  rm -f "$response"
  host=$(url_host "$uri" 2>/dev/null || true)
  [[ $uri == https://* && ( $host == microsoft.com || $host == *.microsoft.com ) ]] || {
    WINDOWS_API_ERROR="Microsoft returned a download URL outside its HTTPS domain."
    windows_manual_fallback "$WINDOWS_API_ERROR"
    return 1
  }
  ISO_URL=$uri
  ISO_NAME="Windows11.iso"
  ok "Microsoft supplied an official Windows ISO link; the ISO will be checked against the published SHA-256 before use."
}

windows_prepare_pin() {
  local digest
  if [[ -n ${U_ISO_SHA256:-} ]]; then
    [[ $ISO_SHA256 =~ ^[[:xdigit:]]{64}$ ]] \
      || die "$E_USAGE" "The supplied Windows SHA-256 must contain exactly 64 hexadecimal characters."
    WIN_PIN_SOURCE="operator-supplied"
    return 0
  fi
  if [[ $WIN_PIN_SOURCE == operator-supplied && -n ${WINDOWS_LANG:-} ]]; then
    # An explicit language is the user's signal to replace a remembered
    # operator pin with the current Microsoft Windows 11 release.
    ISO_SHA256=""
    WIN_PIN_SOURCE=""
    WIN_PIN_LANG=""
  fi
  if [[ -n $ISO_FILE ]]; then
    [[ -f $ISO_FILE ]] || die "$E_USAGE" "--iso: no such file: $ISO_FILE"
    if [[ $WIN_PIN_SOURCE == operator-supplied && $ISO_SHA256 =~ ^[[:xdigit:]]{64}$ ]]; then
      digest=$(sha256_of "$ISO_FILE") || die "$E_INTEGRITY" "Could not hash the selected Windows ISO."
      [[ ${digest,,} == "${ISO_SHA256,,}" ]] \
        || die "$E_INTEGRITY" "The selected ISO does not match the saved operator-supplied pin. The file was preserved."
      return 0
    fi
    windows_fetch_hash_table
    windows_match_local_iso "$ISO_FILE" || {
      die "$E_INTEGRITY" "The supplied ISO does not match any SHA-256 on Microsoft's current Windows 11 page. The original file was preserved. For older Windows media, provide an independently trusted Microsoft SHA-256 with --sha256."
    }
    return 0
  fi
  if [[ -n $ISO_SHA256 && ( $WIN_PIN_SOURCE == microsoft-official-sha256 || $WIN_PIN_SOURCE == operator-supplied ) ]]; then
    return 0
  fi
  windows_fetch_hash_table
  if [[ -s $ISO ]]; then
    windows_match_local_iso "$ISO" || {
      die "$E_INTEGRITY" "The existing Windows ISO does not match a hash on Microsoft's current page. It was preserved and will not be booted. Use --iso PATH to verify a different file, or explicitly choose a current Microsoft download."
    }
    return 0
  fi
  windows_choose_language || {
    windows_manual_fallback "${WINDOWS_API_ERROR:-Microsoft did not provide a usable language selection.}"
    die "$E_NET" "No Windows ISO was downloaded or marked ready."
  }
}

iso_is_verified() {
  if [[ ( $DISTRO == win11 || $DISTRO == windows ) && -z $ISO_SHA256 ]]; then
    windows_pin_load || return 1
  fi
  [[ -s $ISO && -s $ISO_VERIFIED ]] || return 1
  local recorded size mtime current
  read -r recorded size mtime < "$ISO_VERIFIED" || return 1
  [[ ( $DISTRO != win11 && $DISTRO != windows ) || ( -n $ISO_SHA256 && $recorded == "$ISO_SHA256" ) ]] || return 1
  [[ $size == "$(file_size "$ISO")" && $mtime == "$(file_mtime "$ISO")" ]] || return 1
  if [[ $DISTRO == win11 || $DISTRO == windows ]]; then
    current=$(sha256_of "$ISO") || return 1
    if [[ $current != "$ISO_SHA256" ]]; then
      rm -f "$ISO_VERIFIED"
      warn "The Windows ISO no longer matches its pinned SHA-256. The verification mark was revoked; the original file was kept."
      return 1
    fi
  fi
  return 0
}

iso_verified_sha() { awk '{print $1}' "$ISO_VERIFIED"; }

verify_download() {
  local file=$1 orig=$2 list="" signed_list=0 iso_sig=0 hash_ok=0 pin_ok=0 sha256 algohash expect record_url
  : > "$VERIFY_REC.tmp"
  record_url=$ISO_URL
  if [[ ( $DISTRO == windows || $DISTRO == win11 ) && $WIN_PIN_SOURCE == microsoft-official-sha256 ]]; then
    record_url="Microsoft official Windows download service (expiring URL not stored)"
  fi
  record "TARGET distro=$DISTRO arch=$TARGET_ARCH url=$record_url"

  if [[ -n $SUMS_URL || -n $ISO_SIG_URL ]]; then prepare_keyring; fi

  if [[ -n $SUMS_URL ]]; then
    vfetch "$SUMS_URL" "$SUMS_FILE" protected
    if [[ $SUMS_CLEARSIGNED == 1 ]]; then
      verify_clearsigned "$SUMS_FILE" "$SUMS_FILE.plain" "checksum list" || return 1
      list="$SUMS_FILE.plain"; signed_list=1
    elif [[ -n $SUMS_SIG_URL ]]; then
      vfetch "$SUMS_SIG_URL" "$SUMS_FILE.sig" protected
      verify_detached "$SUMS_FILE.sig" "$SUMS_FILE" "checksum list" || return 1
      list="$SUMS_FILE"; signed_list=1
    else
      list="$SUMS_FILE"
      info "Checksum list is unsigned; it is a secondary check behind the ISO signature"
    fi
  fi

  if [[ -n $ISO_SIG_URL ]]; then
    vfetch "$ISO_SIG_URL" "$ISO_SIG_FILE" protected
    info "Checking the ISO signature (reads the whole file)"
    verify_detached "$ISO_SIG_FILE" "$file" "ISO image" || return 30   # 30 = the image itself is bad
    iso_sig=1
  fi

  info "Hashing the ISO (one pass)"
  write_libs
  if [[ -n $PYTHON && $SUMS_ALGO == sha512 ]]; then
    local both; both=$("$PYTHON" "$LIB/hashfile.py" "$file" sha256,sha512)
    sha256=$(awk '$1=="sha256"{print $2}' <<<"$both"); algohash=$(awk '$1=="sha512"{print $2}' <<<"$both")
  else
    sha256=$(sha256_of "$file"); algohash=$sha256
    [[ -z $list || $SUMS_ALGO == sha256 ]] || algohash=$(sha512_of "$file")
  fi
  if [[ -n $list ]]; then
    expect=$(sums_lookup "$list" "$orig" "$SUMS_ALGO")
    if [[ -z $expect ]]; then
      err "$orig is not listed in the checksum file. The vendor may have published a newer release; set ISO_URL."
      return 1
    fi
    if [[ $algohash != "$expect" ]]; then
      err "$SUMS_ALGO MISMATCH for $orig (expected $expect, got $algohash)"
      return 30   # 30 = the image itself is bad
    fi
    ok "$SUMS_ALGO matches the published checksum"
    hash_ok=1
    record "HASH algo=$SUMS_ALGO value=$expect name=$orig signed_list=$signed_list"
  fi

  if [[ $DISTRO == win11 || $DISTRO == windows ]]; then
    [[ $ISO_SHA256 =~ ^[[:xdigit:]]{64}$ ]] || {
      err "Windows media needs a trusted SHA-256 pin (64 hex characters). Use --sha256 or ISO_SHA256."
      return 1
    }
    if [[ $sha256 != "$ISO_SHA256" ]]; then
      err "SHA-256 PIN MISMATCH for $orig (expected $ISO_SHA256, got $sha256)"
      return 30
    fi
    if [[ $WIN_PIN_SOURCE == microsoft-official-sha256 ]]; then
      ok "Windows ISO SHA-256 matches Microsoft's published value for $WIN_PIN_LANG"
      record "HASH algo=sha256 value=$ISO_SHA256 source=microsoft-official-page language=\"$WIN_PIN_LANG\" page_sha256=${WIN_PAGE_SHA256:-saved-pin} name=$orig"
    else
      ok "Windows ISO SHA-256 matches the explicitly supplied pin"
      record "HASH algo=sha256 value=$ISO_SHA256 source=operator-pin name=$orig"
    fi
    pin_ok=1
  fi

  if (( (signed_list && hash_ok) || iso_sig || pin_ok )); then
    record "ISO sha256=$sha256 size=$(file_size "$file") name=$orig"
    printf '%s\n' "$sha256" > "$VERIFY_REC.sha"
    return 0
  fi
  err "No complete signature chain verified this ISO"
  return 1
}

fetch() {
  mkdir -p "$ROOT" "$DL" "$STATE"

  if [[ ( $DISTRO == windows || $DISTRO == win11 ) && -z $(attest_fpr) ]]; then
    info "Creating a local signing key so Microsoft's checksum can be remembered safely."
    attest_init
  fi
  if [[ -n $ISO_FILE && ! -f $ISO_FILE ]]; then die "$E_USAGE" "--iso: no such file: $ISO_FILE"; fi
  if [[ $DISTRO == win11 || $DISTRO == windows ]]; then
    windows_prepare_pin
    [[ $ISO_SHA256 =~ ^[[:xdigit:]]{64}$ ]] \
      || die "$E_USAGE" "Windows media requires a trusted 64-character SHA-256 from Microsoft's page or an independent source."
  fi
  if iso_is_verified; then
    ok "ISO present and verified: $ISO"
    return 0
  fi
  if [[ -z $SUMS_URL && -z $ISO_SIG_URL && -z $ISO_SHA256 && $ALLOW_UNVERIFIED != 1 ]]; then
    die "No checksum or signature source for $DISTRO. Set SUMS_URL or ISO_SIG_URL, or ALLOW_UNVERIFIED=1."
  fi

  local target code rc attempt=0 resumed=0 remote=0 have need_mb avail_mb vrc=0
  # Cheap checks first: if the vendor key cannot be confirmed, say so now, not after 6 GB.
  if [[ -n $SUMS_URL || -n $ISO_SIG_URL ]]; then
    info "Checking the vendor signing key before the big download"
    prepare_keyring
  fi
  if [[ ! -s $ISO ]]; then
    if [[ -n $ISO_URL ]]; then
      remote=$(curl -sIL --proto-redir '=https' --connect-timeout 20 "$ISO_URL" 2>/dev/null \
               | awk 'tolower($1)=="content-length:" {gsub("\r","",$2); n=$2} END{print n+0}' || echo 0)
    else
      remote=0
    fi
    adopt_existing_iso "$remote" || true
  fi
  if [[ ( $DISTRO == windows || $DISTRO == win11 ) && ! -s $ISO && -z $ISO_URL ]]; then
    if [[ $WIN_PIN_SOURCE == microsoft-official-sha256 ]]; then
      windows_resolve_download || die "$E_NET" "Could not resolve an official Microsoft ISO link. No unverified ISO was used."
    elif [[ $WIN_PIN_SOURCE == operator-supplied ]]; then
      die "$E_USAGE" "No local ISO matches the saved operator-supplied SHA-256. To select current Windows 11 instead, rerun with --windows-language en-us (or another Microsoft language) before windows-download."
    else
      die "$E_USAGE" "No Windows ISO was found that matches the supplied SHA-256 pin. Place the ISO in a detected download folder, pass --iso PATH, or add a folder with EXTRA_ISO_DIRS. The source file is never renamed or modified."
    fi
  fi
  if [[ -s $ISO ]]; then
    target=$ISO
    info "ISO present but not verified. Verifying now."
  else
    target="$ISO.part"
    [[ -s $ISO.part ]] && resumed=1
    have=$(file_size "$ISO.part" 2>/dev/null || echo 0)
    if (( remote > 0 )); then
      need_mb=$(( (remote - have) / 1048576 + 1 )); avail_mb=$(free_mb "$DL")
      if (( avail_mb < need_mb + 256 )); then
        die "$E_DISK" "Not enough space for the download: need about $need_mb MB more, only $avail_mb MB free."
      fi
    fi
    info "Downloading $ISO_NAME (about ${P_ISO_MB} MB). Resumable: re-run to continue."
    while :; do
      rc=0
      code=$(curl -L --proto-redir '=https' -C - --retry 5 --retry-delay 5 --connect-timeout 30 \
                  --speed-limit 10240 --speed-time 60 \
                  -# -o "$ISO.part" -w '%{http_code}' "$ISO_URL") || rc=$?
      if [[ $code == 416 ]]; then info "Download was already complete"; break; fi
      if (( rc == 0 )) && [[ $code =~ ^[23] ]]; then break; fi
      if (( rc == 0 )) && [[ $code =~ ^[45] ]]; then
        rm -f "$ISO.part"
        if [[ $DISTRO == win11 || $DISTRO == windows ]]; then
          die "$E_NET" "The Microsoft ISO download server answered HTTP $code. The partial download was discarded; no ISO was marked ready."
        fi
        die "$E_NET" "The server answered HTTP $code for $ISO_URL. The partial file was discarded."
      fi
      if (( rc == 33 )); then   # the server cannot resume: a stale partial file would never complete
        warn "This server does not support resuming. Discarding the partial file and starting over."
        rm -f "$ISO.part"; resumed=0
      fi
      attempt=$((attempt+1))
      (( attempt < 5 )) || die "$E_NET" "Download kept failing (curl error $rc). Your progress is saved; re-run fetch to resume."
      warn "Download interrupted (curl error $rc). Retrying in $((attempt*5))s (attempt $attempt of 5); progress is kept."
      sleep $((attempt*5))
    done
    if (( remote > 0 )) && [[ $(file_size "$ISO.part") != "$remote" ]]; then
      warn "Downloaded size $(file_size "$ISO.part") differs from the server's $remote; verification will decide."
    fi
    sync_file "$ISO.part"
  fi

  if [[ -z $SUMS_URL && -z $ISO_SIG_URL && -z $ISO_SHA256 ]]; then
    [[ $target == "$ISO.part" ]] && mv -f "$ISO.part" "$ISO"
    rm -f "$ISO_VERIFIED"
    warn "ISO is UNVERIFIED (ALLOW_UNVERIFIED=1)"
    return 0
  fi

  ( verify_download "$target" "$ISO_NAME" ) || vrc=$?
  if (( vrc == 0 )); then
    [[ $target == "$ISO.part" ]] && mv -f "$ISO.part" "$ISO"
    if [[ ( $DISTRO == windows || $DISTRO == win11 ) && $WIN_PIN_SOURCE == operator-supplied ]]; then
      windows_operator_pin_save
    fi
    mv -f "$VERIFY_REC.tmp" "$VERIFY_REC"
    printf '%s %s %s\n' "$(cat "$VERIFY_REC.sha")" "$(file_size "$ISO")" "$(file_mtime "$ISO")" > "$ISO_VERIFIED"
    rm -f "$VERIFY_REC.sha"
    ok "ISO verified: $ISO"
    return 0
  fi
  rm -f "$VERIFY_REC.tmp" "$VERIFY_REC.sha"
  if (( vrc == 30 )); then
    # A bad partial/download is disposable; never delete a user-supplied source file.
    rm -f "$ISO.part" "$ISO_VERIFIED"
    if [[ ( $DISTRO == windows || $DISTRO == win11 ) && $target == "$ISO" ]]; then
      die "$E_INTEGRITY" "The Windows ISO failed its trusted SHA-256 check. The original file was preserved and its verification mark was removed."
    fi
    if [[ $target == "$ISO" ]]; then
      local source_real="" managed_real=""
      if [[ -n $ISO_FILE ]]; then
        source_real=$(readlink -f "$ISO_FILE" 2>/dev/null || echo "$ISO_FILE")
        managed_real=$(readlink -f "$ISO" 2>/dev/null || echo "$ISO")
      fi
      [[ -n $ISO_FILE && $source_real == "$managed_real" ]] || rm -f "$ISO"
    fi
    if (( resumed )) && [[ ${FETCH_RETRIED:-0} != 1 ]]; then
      warn "A resumed download did not match its trusted checksum/signature (a stale partial file is the usual cause). Downloading again from scratch, once."
      FETCH_RETRIED=1; fetch; return
    fi
    die "$E_INTEGRITY" "The image did not match the configured trusted checksum/signature. The managed verification mark was removed; any original --iso file was preserved."
  fi
  # anything else (key lookup, network, checksum list): the download itself is fine, so KEEP it
  [[ $target == "$ISO.part" ]] && mv -f "$ISO.part" "$ISO"
  info "Your download is complete and was kept: $ISO ($(file_size "$ISO") bytes)"
  die "$E_NET" "The download is safe; only the verification step could not finish (see above). Fix the cause or try again later, then run fetch again. It will only re-verify, not download again."
}

# =============================================================================
# Extract boot files
# =============================================================================
pick_shortest() { awk '{ print length($0), $0 }' | sort -n | head -n1 | cut -d' ' -f2-; }

discover_layout() {
  local list=$1
  [[ -n $K ]] || K=$(grep -E '(^|/)(vmlinuz|vmlinuz-linux|loader/linux)$' <<<"$list" | pick_shortest || true)
  [[ -n $K ]] || K=$(grep -E '(^|/)vmlinuz[^/]*$' <<<"$list" | grep -viE 'efi|grub' | pick_shortest || true)
  [[ -n $I ]] || I=$(grep -E '(^|/)(initrd|initrd\.img|initramfs-linux\.img|sysresccd\.img|loader/initrd)$' <<<"$list" \
                     | grep -vi fallback | pick_shortest || true)
  if [[ $FAMILY != casper && -z $R ]]; then
    R=$(grep -E '(^|/)(filesystem\.squashfs|airootfs\.sfs|airootfs\.erofs|squashfs\.img)$' <<<"$list" | pick_shortest || true)
  fi
}

ensure_wimboot() {
  local got
  need sha256sum
  mkdir -p "$DL"
  if [[ -s $DL/wimboot ]]; then
    got=$(sha256_of "$DL/wimboot" 2>/dev/null || true)
    if [[ $got == "$WIMBOOT_SHA256" ]]; then
      info "Using cached wimboot $WIMBOOT_VERSION after SHA-256 verification"
      return 0
    fi
    warn "Cached wimboot did not match the pinned release hash; discarding that cache file."
    rm -f "$DL/wimboot"
  fi
  info "Downloading pinned wimboot $WIMBOOT_VERSION"
  vfetch "$WIMBOOT_URL" "$DL/wimboot" protected
  got=$(sha256_of "$DL/wimboot" 2>/dev/null || true)
  if [[ $got != "$WIMBOOT_SHA256" ]]; then
    rm -f "$DL/wimboot"
    die "$E_INTEGRITY" "wimboot $WIMBOOT_VERSION failed its pinned SHA-256 check; it was deleted and will not be installed."
  fi
  ok "wimboot $WIMBOOT_VERSION matches its pinned SHA-256"
}

extract() {
  [[ -s $ISO ]] || die "ISO missing: $ISO. Run: $0 --distro $DISTRO --arch $TARGET_ARCH fetch"
  if ! iso_is_verified; then
    [[ $FAMILY != wimboot ]] || die "$E_INTEGRITY" "Windows Setup requires a verified ISO. Run fetch with --sha256 first (and --iso PATH if the ISO is outside detected download folders)."
    [[ $ALLOW_UNVERIFIED == 1 ]] || die "ISO is not verified. Run fetch again, or set ALLOW_UNVERIFIED=1."
    warn "Extracting from an UNVERIFIED ISO"
  fi
  need bsdtar

  info "Reading the ISO file table"
  local raw list dot=""
  raw=$(bsdtar -tf "$ISO") || die "Cannot read $ISO as an ISO image"
  [[ $(head -n1 <<<"$raw") == ./* ]] && dot="./"
  list=$(sed 's|^\./||' <<<"$raw")
  has() { grep -qxF "$1" <<<"$list"; }

  local K="" I="" R="" S="" B="" U=""
  has "$P_KERNEL" && K=$P_KERNEL
  has "$P_INITRD" && I=$P_INITRD
  if [[ -n $P_ROOTFS ]] && has "$P_ROOTFS"; then R=$P_ROOTFS; fi
  if [[ $FAMILY != wimboot && ( -z $K || -z $I || ( $FAMILY != casper && -z $R ) ) ]]; then
    warn "Preset paths not all found. The vendor may have changed its layout; discovering."
    discover_layout "$list"
  fi
  if [[ $FAMILY == wimboot ]]; then
    ensure_wimboot
    mkdir -p "$HTTP/win" "$HTTP/iso" "$STATE"
    cp -f "$DL/wimboot" "$HTTP/wimboot"
    info "Extracting BCD, boot.sdi, and boot.wim from the ISO"
    local bcd_entry sdi_entry wim_entry stage="$HTTP/win.extract"
    bcd_entry=$(awk 'tolower($0) ~ /(^|\/)boot\/bcd$/{print}' <<<"$list" | pick_shortest || true)
    sdi_entry=$(awk 'tolower($0) ~ /(^|\/)boot\/boot\.sdi$/{print}' <<<"$list" | pick_shortest || true)
    wim_entry=$(awk 'tolower($0)=="sources/boot.wim"{print; exit}' <<<"$list")
    [[ -n $wim_entry ]] || wim_entry=$(awk 'tolower($0) ~ /(^|\/)boot\.wim$/{print}' <<<"$list" | pick_shortest || true)
    [[ -n $bcd_entry && -n $sdi_entry && -n $wim_entry ]] || \
      die "$E_USAGE" "This ISO is not WIM-based Windows Setup media (needs boot/BCD, boot/boot.sdi, and sources/boot.wim). For other bootable Windows ISOs, use the verified read-only USB route: $0 usb-boot."
    rm -rf "$stage"; mkdir -p "$stage"
    bsdtar -xOf "$ISO" "$dot$bcd_entry" > "$stage/bcd" || { rm -rf "$stage"; die "Could not extract Windows BCD."; }
    bsdtar -xOf "$ISO" "$dot$sdi_entry" > "$stage/boot.sdi" || { rm -rf "$stage"; die "Could not extract Windows boot.sdi."; }
    bsdtar -xOf "$ISO" "$dot$wim_entry" > "$stage/boot.wim" || { rm -rf "$stage"; die "Could not extract Windows boot.wim."; }
    [[ -s $stage/bcd && -s $stage/boot.sdi && -s $stage/boot.wim ]] || { rm -rf "$stage"; die "Windows boot files extracted empty."; }
    mkdir -p "$HTTP/win/boot" "$HTTP/win/sources"
    mv -f "$stage/bcd" "$HTTP/win/boot/bcd"
    mv -f "$stage/boot.sdi" "$HTTP/win/boot/boot.sdi"
    mv -f "$stage/boot.wim" "$HTTP/win/sources/boot.wim"
    rmdir "$stage"
    rm -f "$HTTP/iso/windows.iso"
    ln -f "$ISO" "$HTTP/iso/windows.iso" 2>/dev/null || \
      ln -sf "$(readlink -f "$ISO")" "$HTTP/iso/windows.iso"
    {
      printf 'KERNEL_REL=wimboot\nINITRD_REL=win/sources/boot.wim\nROOTFS_REL=win/boot/bcd\nSHA_REL=win/boot/boot.sdi\nBASEDIR=\nUCODE_RELS=\n'
    } | atomic_write "$LAYOUT"
    chmod -R a+rX "$HTTP"
    ok "Windows Setup boot files ready; verified ISO is streamed at /iso/windows.iso"
    return 0
  fi

  [[ -n $K ]] || die "No kernel found in the ISO. List it with: bsdtar -tf $ISO | less"
  [[ -n $I ]] || die "No initrd found in the ISO"
  [[ $FAMILY == casper || -n $R ]] || die "No root filesystem image found in the ISO"

  if [[ $FAMILY == archiso ]]; then
    B=${R%%/*}
    local cand="${R%/*}/airootfs.sha512"
    has "$cand" && S=$cand
    if [[ $INCLUDE_UCODE == 1 ]]; then
      local u
      for u in "$B/boot/intel-ucode.img" "$B/boot/amd-ucode.img" "$B/boot/intel_ucode.img" "$B/boot/amd_ucode.img"; do
        has "$u" && U+="$u "
      done
    fi
  fi
  U=${U% }

  ok "kernel  : $K"
  ok "initrd  : $I"
  [[ -n $R ]] && ok "rootfs  : $R"
  [[ -n $S ]] && ok "checksum: $S"
  [[ -n $U ]] && ok "ucode   : $U"

  local -a files=("$dot$K" "$dot$I")
  [[ -n $R ]] && files+=("$dot$R")
  [[ -n $S ]] && files+=("$dot$S")
  local u
  for u in $U; do files+=("$dot$u"); done

  info "Extracting (the root image can be several GB)"
  mkdir -p "$HTTP"
  local stage="$HTTP.new" need_mb avail_mb rel f
  rm -rf "$stage"; mkdir -p "$stage"
  need_mb=$(bsdtar -tvf "$ISO" 2>/dev/null | awk -v want="$(printf '%s\n' "${files[@]#./}")" '
      BEGIN{n=split(want,a,"\n"); for(i=1;i<=n;i++) w[a[i]]=1}
      { name=$NF; sub(/^\.\//,"",name); if (name in w) sum+=$5 } END{printf "%d", sum/1048576 + 1}' || echo 0)
  avail_mb=$(free_mb "$HTTP")
  if (( need_mb > 1 && avail_mb < need_mb + need_mb/20 + 64 )); then
    rm -rf "$stage"
    die "$E_DISK" "Not enough space to extract: need about $need_mb MB, only $avail_mb MB free. Nothing was changed."
  fi
  if ! bsdtar -xf "$ISO" -C "$stage" "${files[@]}"; then
    rm -rf "$stage"
    die "Extraction failed. Your previous boot files were not touched."
  fi
  for f in "${files[@]}"; do
    rel=${f#./}
    [[ -f $stage/$rel ]] || { rm -rf "$stage"; die "Extraction incomplete: $rel is missing. Your previous boot files were not touched."; }
  done
  # every file is complete: move each into place (renames are atomic; other distros' files stay)
  for f in "${files[@]}"; do
    rel=${f#./}
    mkdir -p "$HTTP/$(dirname "$rel")"
    sync_file "$stage/$rel"
    mv -f "$stage/$rel" "$HTTP/$rel"
  done
  rm -rf "$stage"

  local root_rel=$R
  if [[ $FAMILY == casper ]]; then
    # casper's url= downloads the whole ISO and loop-mounts it, so serve the ISO itself
    mkdir -p "$HTTP/iso"
    rm -f "$HTTP/iso/$ISO_NAME"
    ln -f "$ISO" "$HTTP/iso/$ISO_NAME" 2>/dev/null || ln -sf "$ISO" "$HTTP/iso/$ISO_NAME"
    root_rel="iso/$ISO_NAME"
    ok "Serving the ISO as iso/$ISO_NAME (client downloads it into RAM)"
  fi
  chmod -R a+rX "$HTTP"

  mkdir -p "$STATE"
  {
    printf 'KERNEL_REL=%q\n' "$K"
    printf 'INITRD_REL=%q\n' "$I"
    printf 'ROOTFS_REL=%q\n' "$root_rel"
    printf 'SHA_REL=%q\n' "$S"
    printf 'BASEDIR=%q\n' "$B"
    printf 'UCODE_RELS=%q\n' "$U"
  } | atomic_write "$LAYOUT"
  ok "Boot files ready in $HTTP"
}

load_layout() {
  [[ -f $LAYOUT ]] || die "Not extracted yet. Run: $0 --distro $DISTRO --arch $TARGET_ARCH extract"
  KERNEL_REL=""; INITRD_REL=""; ROOTFS_REL=""; SHA_REL=""; BASEDIR=""; UCODE_RELS=""
  # shellcheck disable=SC1090
  source "$LAYOUT"
}

# =============================================================================
# Configure: kernel args, signed boot script, dnsmasq
# =============================================================================
kernel_args() {
  local t
  case $FAMILY in
    casper)  t="ip=dhcp boot=casper netboot=url url=@BASE@/@ROOTFS@ cloud-config-url=/dev/null --- quiet splash" ;;
    live)    t="boot=live components fetch=@BASE@/@ROOTFS@ ip=dhcp quiet" ;;
    archiso) t="archisobasedir=@BASEDIR@ archiso_http_srv=@BASE@/ ip=dhcp"
             [[ -n $SHA_REL ]] && t+=" checksum=y"
             [[ -n $P_EXTRA_ARGS ]] && t+=" $P_EXTRA_ARGS" ;;
    dracut)  t="root=live:@BASE@/@ROOTFS@ rd.live.image rd.neednet=1 ip=dhcp quiet rhgb" ;;
    wimboot) t="" ;;
    *) die "internal: unknown family $FAMILY" ;;
  esac
  t=${U_BOOT_ARGS:-$t}
  t=${t//@ROOTFS@/$ROOTFS_REL}
  t=${t//@BASEDIR@/$BASEDIR}
  t=${t//@ISO@/iso/$ISO_NAME}
  t=${t//@BASE@/$BASE_URL}
  printf '%s' "$t"
}

require_ipxe_matches_ca() {
  local f
  for f in $(ipxe_files_for_arch); do
    [[ -s $TFTP/$f ]] || die "Missing $f. Run: $0 build-ipxe (or import-ipxe DIR)"
  done
  [[ $VERIFIED_BOOT == 1 ]] || return 0
  [[ -s $IPXE_BUILT ]] || die "No iPXE build record. Run: $0 build-ipxe"
  local want have
  want=$(ca_fpr_hex) || die "No boot CA. Run: $0 attest-init"
  have=$(awk -F= '$1=="ca_sha256"{print $2}' "$IPXE_BUILT")
  [[ $have == "$want" ]] || die "iPXE was built with a different CA ($have). Rebuild: $0 build-ipxe"
}

configure() {
  resolve_network
  load_layout
  save_profile
  write_libs
  if [[ $BOOT_LOADER == shim ]]; then
    shim_supported || die "$E_USAGE" "Ubuntu's signed boot files work for Ubuntu on x86_64 only. Use the iPXE route for $DISTRO / $TARGET_ARCH."
    shim_ready || die "$E_ENV" "Ubuntu's signed boot files are missing. Run: $0 shim-fetch"
    VERIFIED_BOOT=0    # iPXE's own signature chain is not used; the firmware checks Ubuntu's signatures instead
  else
    require_ipxe_matches_ca
  fi
  if [[ $VERIFIED_BOOT == 1 ]]; then
    [[ -s $ATTEST/codesign.key ]] || die "Run: $0 attest-init"
  fi
  mkdir -p "$TFTP" "$HTTP" "$RUN"

  local args vb=$VERIFIED_BOOT
  args=$(kernel_args)

  info "Writing boot.ipxe ($DISTRO / $TARGET_ARCH, verified boot: $vb)"
  {
    echo '#!ipxe'
    echo "set base http://${PHONE_IP}:${HTTP_PORT}"
    echo "echo netboot-android: ${P_LABEL} (${TARGET_ARCH}) from \${base}"
    echo "echo This image needs about ${CLIENT_RAM_GB} GB of RAM on this PC."
    if [[ $FAMILY == wimboot ]]; then
      echo "echo Full verified ISO: \${base}/iso/windows.iso (HTTP byte ranges supported)"
      echo "echo This boots WIM-based Windows Setup/WinPE."
      echo "echo Setup does NOT automatically install from the HTTP ISO URL; its source must be provided separately."
      echo "kernel --name wimboot \${base}/${KERNEL_REL} || goto fail"
      [[ $vb == 1 ]] && echo "imgverify wimboot \${base}/${KERNEL_REL}.sig || goto fail"
      echo "initrd --name bcd \${base}/${ROOTFS_REL} bcd || goto fail"
      [[ $vb == 1 ]] && echo "imgverify bcd \${base}/${ROOTFS_REL}.sig || goto fail"
      echo "initrd --name boot.sdi \${base}/${SHA_REL} boot.sdi || goto fail"
      [[ $vb == 1 ]] && echo "imgverify boot.sdi \${base}/${SHA_REL}.sig || goto fail"
      echo "initrd --name boot.wim \${base}/${INITRD_REL} boot.wim || goto fail"
      [[ $vb == 1 ]] && echo "imgverify boot.wim \${base}/${INITRD_REL}.sig || goto fail"
      echo "boot || goto fail"
    else
    echo "kernel --name kernel \${base}/${KERNEL_REL} ${args} || goto fail"
    [[ $vb == 1 ]] && echo "imgverify kernel \${base}/${KERNEL_REL}.sig || goto fail"
    local n=0 u
    for u in $UCODE_RELS; do
      echo "initrd --name ucode${n} \${base}/${u} || goto fail"
      [[ $vb == 1 ]] && echo "imgverify ucode${n} \${base}/${u}.sig || goto fail"
      n=$((n+1))
    done
    echo "initrd --name initrd \${base}/${INITRD_REL} || goto fail"
    [[ $vb == 1 ]] && echo "imgverify initrd \${base}/${INITRD_REL}.sig || goto fail"
    echo "boot || goto fail"
    fi
    echo ":fail"
    echo "echo Boot failed, or a signature did not verify. Refusing to boot."
    echo "shell"
  } | atomic_write "$TFTP/boot.ipxe"

  if [[ $vb == 1 ]]; then
    info "Signing boot files with the local code-signing certificate"
    cms_sign "$TFTP/boot.ipxe"
    cms_sign "$HTTP/$KERNEL_REL"
    cms_sign "$HTTP/$INITRD_REL"
    if [[ $FAMILY == wimboot ]]; then
      cms_sign "$HTTP/$ROOTFS_REL"
      cms_sign "$HTTP/$SHA_REL"
      ok "Signed: boot.ipxe, wimboot, BCD, boot.sdi, and boot.wim"
    else
      local u
      for u in $UCODE_RELS; do cms_sign "$HTTP/$u"; done
      ok "Signed: boot.ipxe, kernel, initrd${UCODE_RELS:+, microcode}"
    fi
  elif [[ $BOOT_LOADER == shim ]]; then
    info "Secure Boot route: Ubuntu's own signatures protect shim, grub and the kernel; nothing of yours needs signing"
  else
    warn "VERIFIED_BOOT=0: boot files are NOT signed and the client will not check them"
  fi
  [[ $BOOT_LOADER == shim ]] && write_grub_cfg

  # dnsmasq appends ".0" to pxe-service basenames that have no extension
  [[ -s $TFTP/undionly.kpxe ]] && cp -f "$TFTP/undionly.kpxe" "$TFTP/undionly.0"
  prepare_tftp_serve
  prepare_http_boot_files

  local mode_label=$MODE
  [[ $DHCP_MODE == usb ]] && mode_label="USB RNDIS direct"
  info "Writing dnsmasq.conf ($mode_label mode on $IFACE, $NET/$PREFIX_LEN)"
  {
    echo "# netboot-android $SCRIPT_VERSION - generated $(now_iso)"
    echo "port=0"
    echo "interface=$IFACE"
    echo "bind-interfaces"
    echo "except-interface=lo"
    echo "log-dhcp"
    echo "log-facility=-"
    echo "user=root"
    echo "group=root"
    echo "pid-file=$RUN/dnsmasq.pid"
    echo "dhcp-leasefile=$RUN/dnsmasq.leases"
    echo "enable-tftp"
    echo "tftp-root=$TFTP_SERVE"
    if [[ $MODE == proxy ]]; then
      echo "# Proxy-DHCP: the existing DHCP server keeps assigning addresses"
      echo "dhcp-range=$NET,proxy,$MASK"
    else
      direct_pool
      echo "# Direct mode: this host is the only DHCP server on the link"
      echo "dhcp-range=$POOL_START,$POOL_END,$MASK,1h"
      echo "dhcp-authoritative"
      echo "dhcp-option=3"
      echo "dhcp-option=6"
    fi
    echo "dhcp-userclass=set:ipxe,iPXE"
    echo "dhcp-match=set:efi64,option:client-arch,7"
    echo "dhcp-match=set:efi64,option:client-arch,9"
    echo "dhcp-match=set:arm64,option:client-arch,11"
    echo "pxe-prompt=\"netboot-android\",0"
    if [[ $BOOT_LOADER == shim ]]; then
      echo "pxe-service=tag:!ipxe,X86-64_EFI,\"netboot-android (UEFI, Secure Boot ok)\",shimx64.efi"
      echo "pxe-service=tag:!ipxe,BC_EFI,\"netboot-android (UEFI, Secure Boot ok)\",shimx64.efi"
    elif [[ $TARGET_ARCH == x86_64 ]]; then
      echo "pxe-service=tag:!ipxe,x86PC,\"netboot-android (BIOS)\",undionly"
      echo "pxe-service=tag:!ipxe,X86-64_EFI,\"netboot-android (UEFI)\",ipxe.efi"
      echo "pxe-service=tag:!ipxe,BC_EFI,\"netboot-android (UEFI)\",ipxe.efi"
    else
      echo "pxe-service=tag:!ipxe,ARM64_EFI,\"netboot-android (ARM64 UEFI)\",ipxe-arm64.efi"
    fi
    echo "# First match wins"
    echo "dhcp-boot=tag:ipxe,boot.ipxe"
    if [[ $BOOT_LOADER == shim ]]; then
      echo "dhcp-boot=tag:efi64,shimx64.efi"
    elif [[ $TARGET_ARCH == x86_64 ]]; then
      echo "dhcp-boot=tag:efi64,tag:!ipxe,ipxe.efi"
      echo "dhcp-boot=tag:!efi64,tag:!arm64,tag:!ipxe,undionly.kpxe"
    else
      echo "dhcp-boot=tag:arm64,tag:!ipxe,ipxe-arm64.efi"
    fi
  } | atomic_write "$DNSMASQ_CONF"

  chmod -R a+rX "$TFTP" "$HTTP" 2>/dev/null || true
  chmod a+rx "$ROOT"

  info "Recording the integrity manifest (hashes every served file)"
  write_manifest
  {
    echo "configured=$(now_iso)"
    echo "iface=$IFACE mode=$MODE net=$NET/$PREFIX_LEN phone=$PHONE_IP port=$HTTP_PORT loader=$BOOT_LOADER"
    echo "args=$args"
  } | atomic_write "$STATE/$DISTRO-$TARGET_ARCH.config"

  ok "Configured"
  info "Kernel arguments: $args"
  if (( IS_HOTSPOT )); then
    warn "$IFACE looks like this phone's hotspot. Android's own DHCP server may hold port 67, so dnsmasq may fail to start. A router Wi-Fi network or a direct Ethernet cable (--mode direct) is more reliable."
  fi
}

prepare_tftp_serve() {
  local stage="$TFTP_SERVE.new" f files
  rm -rf -- "$stage"
  mkdir -p "$stage"
  files=$(boot_files)
  while IFS= read -r f; do
    [[ -f $TFTP/$f && ! -L $TFTP/$f ]] || die "$E_INTEGRITY" "Required TFTP loader is missing or symlinked: $f"
    cp -f -- "$TFTP/$f" "$stage/$f"
  done <<<"$files"
  [[ -f $TFTP/boot.ipxe && ! -L $TFTP/boot.ipxe ]] || die "$E_INTEGRITY" "Generated boot.ipxe is missing or symlinked."
  cp -f -- "$TFTP/boot.ipxe" "$stage/boot.ipxe"
  if [[ $VERIFIED_BOOT == 1 ]]; then
    [[ -f $TFTP/boot.ipxe.sig && ! -L $TFTP/boot.ipxe.sig ]] || die "$E_INTEGRITY" "Signed boot.ipxe is missing or symlinked."
    cp -f -- "$TFTP/boot.ipxe.sig" "$stage/boot.ipxe.sig"
  fi
  [[ ! -s $TFTP/undionly.0 ]] || cp -f -- "$TFTP/undionly.0" "$stage/undionly.0"
  if [[ $BOOT_LOADER == shim ]]; then
    [[ -f $TFTP/grub/grub.cfg && ! -L $TFTP/grub/grub.cfg ]] || die "$E_INTEGRITY" "Generated grub.cfg is missing or symlinked."
    mkdir -p "$stage/grub"
    cp -f -- "$TFTP/grub/grub.cfg" "$stage/grub/grub.cfg"
  fi
  chmod -R a+rX "$stage"
  chmod -R a-w "$stage"
  [[ ! -e $TFTP_SERVE ]] || chmod -R u+w "$TFTP_SERVE"
  rm -rf -- "$TFTP_SERVE"
  mv -- "$stage" "$TFTP_SERVE"
}

prepare_http_boot_files() {
  [[ $DISTRO == windows || $DISTRO == win11 ]] || return 0
  [[ $BOOT_LOADER == ipxe && $TARGET_ARCH == x86_64 ]] || return 0
  [[ -s $TFTP/ipxe.efi && -s $TFTP/boot.ipxe ]] || die "$E_INTEGRITY" "Windows HTTP Boot requires the verified iPXE EFI loader and boot script."
  cp -f -- "$TFTP/ipxe.efi" "$HTTP/ipxe.efi"
  cp -f -- "$TFTP/boot.ipxe" "$HTTP/boot.ipxe"
  if [[ $VERIFIED_BOOT == 1 ]]; then
    [[ -s $TFTP/boot.ipxe.sig ]] || die "$E_INTEGRITY" "Signed iPXE boot script signature is missing."
    cp -f -- "$TFTP/boot.ipxe.sig" "$HTTP/boot.ipxe.sig"
  fi
}

# =============================================================================
# Integrity manifest
# =============================================================================
manifest_abs() {
  case "$1" in
    tftp/*) printf '%s/%s' "$TFTP_SERVE" "${1#tftp/}" ;;
    http/*) printf '%s/%s' "$HTTP" "${1#http/}" ;;
    *)      printf '%s/%s' "$ROOT" "$1" ;;
  esac
}

manifest_files() {
  local f u
  echo "tftp/boot.ipxe"
  [[ $VERIFIED_BOOT == 1 ]] && echo "tftp/boot.ipxe.sig"
  for f in $(boot_files); do echo "tftp/$f"; done
  [[ $BOOT_LOADER == shim ]] && echo "tftp/grub/grub.cfg"
  [[ $BOOT_LOADER != shim && -s $TFTP/undionly.0 ]] && echo "tftp/undionly.0"
  echo "http/$KERNEL_REL"
  echo "http/$INITRD_REL"
  [[ -n $ROOTFS_REL ]] && echo "http/$ROOTFS_REL"
  [[ -n $SHA_REL ]] && echo "http/$SHA_REL"
  [[ $FAMILY == wimboot ]] && echo "http/iso/windows.iso"
  if [[ ( $DISTRO == windows || $DISTRO == win11 ) && $BOOT_LOADER == ipxe && $TARGET_ARCH == x86_64 ]]; then
    echo "http/ipxe.efi"
    echo "http/boot.ipxe"
    [[ $VERIFIED_BOOT == 1 ]] && echo "http/boot.ipxe.sig"
  fi
  for u in $UCODE_RELS; do echo "http/$u"; done
  if [[ $VERIFIED_BOOT == 1 ]]; then
    echo "http/$KERNEL_REL.sig"
    echo "http/$INITRD_REL.sig"
    if [[ $FAMILY == wimboot ]]; then
      echo "http/$ROOTFS_REL.sig"
      echo "http/$SHA_REL.sig"
    fi
    for u in $UCODE_RELS; do echo "http/$u.sig"; done
  fi
  echo "dnsmasq.conf"
  echo "lib/httpd.py"
}

fp_of() { stat -c '%s %Y %i %d' "$1" 2>/dev/null || echo "0 0 0 0"; }

# detached GPG signature with the local attestation key (same identity as self-sign)
gpg_sign_file() {
  [[ -n $(attest_fpr) ]] || return 0
  gpg --homedir "$ATTEST_GNUPG" --batch --no-tty --yes --local-user "$(attest_fpr)" \
      --armor --detach-sign --output "$1.asc" "$1" >/dev/null 2>&1
}
gpg_verify_file() {
  [[ -n $(attest_fpr) ]] || return 0
  [[ -s $1.asc ]] || return 1
  gpg --homedir "$ATTEST_GNUPG" --batch --no-tty --status-fd 1 --verify "$1.asc" "$1" 2>/dev/null \
    | awk -v f="$(attest_fpr)" '$2=="VALIDSIG" && $NF==f {ok=1} END{exit !ok}'
}

# Hashes every served file once. Big files whose size/mtime/inode/device are unchanged
# since a signed earlier run reuse that earlier hash instead of being read again.
write_manifest() {
  local rel f h tmp fpt sz fp a b c d e trust=0 reused=0 hashed=0
  declare -A oh=() ofp=()
  if [[ -f $MANIFEST && -f $MANIFEST.fp ]] && gpg_verify_file "$MANIFEST.fp"; then
    trust=1
    while read -r a b c; do oh[$c]=$a; done < "$MANIFEST"
    while read -r a b c d e; do ofp[$e]="$a $b $c $d"; done < "$MANIFEST.fp"
  fi
  tmp="$MANIFEST.tmp"; fpt="$MANIFEST.fp.tmp"
  : > "$tmp"; : > "$fpt"
  while IFS= read -r rel; do
    f=$(manifest_abs "$rel")
    [[ -f $f ]] || die "Manifest: missing $rel"
    sz=$(file_size "$f"); fp=$(fp_of "$f")
    if [[ $FAMILY == casper && $rel == "http/$ROOTFS_REL" ]] && iso_is_verified; then
      h=$(iso_verified_sha)
    elif [[ $FAMILY == wimboot && $rel == "http/iso/windows.iso" ]] && iso_is_verified; then
      h=$(iso_verified_sha)
    elif (( sz >= BIG_BYTES && trust )) && [[ ${ofp[$rel]:-} == "$fp" && -n ${oh[$rel]:-} ]]; then
      h=${oh[$rel]}; reused=$((reused+1))
    else
      h=$(sha256_of "$f"); hashed=$((hashed+1))
    fi
    printf '%s %s %s\n' "$h" "$sz" "$rel" >> "$tmp"
    printf '%s %s\n' "$fp" "$rel" >> "$fpt"
  done <<<"$(manifest_files)"
  sync_file "$tmp"; sync_file "$fpt"
  mv -f "$fpt" "$MANIFEST.fp"
  mv -f "$tmp" "$MANIFEST"
  rm -f "$MANIFEST.fp.asc"
  gpg_sign_file "$MANIFEST.fp" || warn "Could not sign the fingerprint list; big files will be fully re-hashed at serve time."
  (( reused == 0 )) || info "Reused hashes for $reused unchanged big file(s) instead of re-reading them"
  log_event INFO "manifest written hashed=$hashed reused=$reused"
}

# Tiered gate. Small files: always fully hashed. Big files: skipped when their signed
# fingerprint still matches (checked later in the background by deep_verify_bg).
BIG_FAST=()
verify_manifest() {
  [[ -f $MANIFEST ]] || die "No manifest. Run: $0 configure"
  local h s rel f cur bad=0 checked=0 fast=0 trust=0 a b c d e t0=$SECONDS mode=$DEEP_VERIFY
  declare -A ofp=()
  BIG_FAST=()
  if [[ $mode == auto ]]; then
    if [[ -f $MANIFEST.fp ]] && gpg_verify_file "$MANIFEST.fp"; then
      trust=1
      while read -r a b c d e; do ofp[$e]="$a $b $c $d"; done < "$MANIFEST.fp"
    else
      warn "No valid signed fingerprint list: every file will be fully re-hashed (slower)."
    fi
  fi
  info "Integrity gate: checking every served file (mode: $mode)"
  while read -r h s rel; do
    f=$(manifest_abs "$rel")
    if [[ ! -f $f ]]; then err "MISSING: $rel"; bad=$((bad+1)); continue; fi
    if [[ $(file_size "$f") != "$s" ]]; then err "SIZE CHANGED: $rel"; bad=$((bad+1)); continue; fi
    if (( s >= BIG_BYTES && trust )) && [[ ${ofp[$rel]:-} == "$(fp_of "$f")" ]]; then
      BIG_FAST+=("$h $rel"); fast=$((fast+1)); checked=$((checked+1)); continue
    fi
    if [[ $mode == 0 ]] && (( s >= BIG_BYTES )); then checked=$((checked+1)); continue; fi
    cur=$(sha256_of "$f")
    if [[ $cur != "$h" ]]; then err "HASH MISMATCH: $rel"; bad=$((bad+1)); continue; fi
    checked=$((checked+1))
  done < "$MANIFEST"
  (( bad == 0 )) || die "$E_INTEGRITY" "Integrity gate FAILED ($bad file(s)). Refusing to serve. Re-run extract and configure."
  ok "Integrity gate passed ($checked files, $fast big file(s) by fingerprint, $((SECONDS-t0))s)"
}

# Runs niced in the background while serving; stops everything loudly on a mismatch.
DEEP_PID=""
deep_verify_bg() {
  local item h rel cur np=""
  command -v ionice >/dev/null 2>&1 && np="ionice -c3"
  for item in "${BIG_FAST[@]}"; do
    h=${item%% *}; rel=${item#* }
    cur=$($np nice -n 19 sha256sum "$(manifest_abs "$rel")" 2>/dev/null | awk '{print $1}')
    if [[ $cur != "$h" ]]; then
      printf '%s\n' "$rel" > "$RUN/DEEP_FAIL"
      err "BACKGROUND VERIFY FAILED for $rel: it changed on disk. Stopping the servers."
      kill_servers
      return 1
    fi
  done
  : > "$RUN/DEEP_OK"
  log_event INFO "background deep verify passed (${#BIG_FAST[@]} file(s))"
}

# =============================================================================
# Attestation reports
# =============================================================================
attest_report() {
  [[ -n $(attest_fpr) ]] || die "Run: $0 attest-init first"
  load_layout
  [[ -f $MANIFEST ]] || die "Run: $0 configure first"
  mkdir -p "$ATTEST/reports"

  local ts plain out h
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  plain="$ATTEST/reports/report-$ts.txt"
  out="$plain.asc"

  {
    echo "netboot-android attestation report"
    echo "version=$SCRIPT_VERSION"
    echo "generated=$(now_iso)"
    echo "host=$(uname -srm)"
    if (( IS_ANDROID )); then
      echo "android_model=$(getprop ro.product.model 2>/dev/null || echo unknown)"
      echo "android_build=$(getprop ro.build.fingerprint 2>/dev/null || echo unknown)"
    fi
    echo
    echo "[identity]"
    echo "script_sha256=$(sha256_of "$SELF")"
    if [[ -f $IPXE_BUILT ]]; then echo "loader_record=$(tr '\n' ' ' < "$IPXE_BUILT" | cut -c1-240)"; fi
    echo "script_signed_sha256=$(awk '{print $1}' "$ATTEST/script.sha256" 2>/dev/null || echo none)"
    echo "attest_key=$(attest_fpr)"
    echo "boot_ca_sha256=$(ca_fpr_hex 2>/dev/null || echo none)"
    if [[ -n $RELEASE_TIME ]]; then
      echo "release_time=$(epoch_to_iso "$RELEASE_TIME")"
      echo "release_code=$(release_code "$SELF" "$RELEASE_TIME" | awk '{print $2}')"
    else
      echo "release_time=none"
    fi
    echo
    echo "[target]"
    echo "distro=$DISTRO arch=$TARGET_ARCH family=$FAMILY label=\"$P_LABEL\""
    echo "vendor_key=$KEY_FPR"
    echo "iso_url=$ISO_URL"
    if iso_is_verified; then echo "iso_verified_sha256=$(iso_verified_sha)"; else echo "iso_verified=no"; fi
    echo
    echo "[vendor-verification]"
    if [[ -f $VERIFY_REC ]]; then cat "$VERIFY_REC"; else echo "none"; fi
    echo
    echo "[tls-pins]"
    echo "snapshot_date=$PIN_SNAPSHOT_DATE"
    for h in $(pin_hosts_for_target); do
      if [[ -s $PIN_DIR/$h ]]; then
        echo "pin host=$h source=refreshed keys=$(active_pins "$h" | grep -c . || true)"
      else
        echo "pin host=$h source=snapshot keys=$(active_pins "$h" | grep -c . || true)"
      fi
    done
    echo "last_audit:"
    tail -n 20 "$PIN_AUDIT" 2>/dev/null | sed 's/^/  /' || true
    echo
    echo "[ipxe]"
    if [[ -f $IPXE_BUILT ]]; then cat "$IPXE_BUILT"; else echo "none"; fi
    echo
    echo "[boot]"
    cat "$STATE/$DISTRO-$TARGET_ARCH.config" 2>/dev/null || echo "not configured"
    echo "verified_boot=$VERIFIED_BOOT"
    echo
    echo "[files]"
    awk '{print "FILE", $1, $2, $3}' "$MANIFEST"
  } > "$plain"

  gpg --homedir "$ATTEST_GNUPG" --batch --no-tty --yes --local-user "$(attest_fpr)" \
      --clearsign --output "$out" "$plain" || die "Signing the report failed"
  rm -f "$plain"

  cp -f "$out" "$HTTP/attestation.txt.asc"
  cp -f "$ATTEST/attest-key.asc" "$HTTP/attest-key.asc"
  cp -f "$ATTEST/ca.crt" "$HTTP/attest-ca.crt" 2>/dev/null || true
  chmod a+r "$HTTP/attestation.txt.asc" "$HTTP/attest-key.asc" "$HTTP/attest-ca.crt" 2>/dev/null || true

  ok "Signed report: $out"
  info "Also published to clients at $BASE_URL/attestation.txt.asc" 2>/dev/null || true
}

verify_attest() {
  local file=${1:-}
  if [[ -z $file ]]; then
    file=$(ls -1t "$ATTEST"/reports/*.asc 2>/dev/null | head -n1 || true)
  fi
  [[ -n $file && -f $file ]] || die "No report found. Run: $0 attest"

  local st plain bad=0 n=0 tag h s rel cur
  st=$(mktemp); plain=$(mktemp)
  gpg --homedir "$ATTEST_GNUPG" --batch --no-tty --yes --status-file "$st" \
      --output "$plain" --decrypt "$file" >/dev/null 2>&1 || true
  if ! awk -v f="$(attest_fpr)" '$2=="VALIDSIG" && $NF==f {x=1} END{exit !x}' "$st"; then
    rm -f "$st" "$plain"
    die "Report signature INVALID or not made by this device's attestation key"
  fi
  ok "Report signature valid: $(basename "$file")"

  info "Re-hashing every file listed in the report"
  while read -r tag h s rel; do
    [[ $tag == FILE ]] || continue
    n=$((n+1))
    if [[ ! -f $ROOT/$rel ]]; then err "MISSING: $rel"; bad=$((bad+1)); continue; fi
    cur=$(sha256_of "$ROOT/$rel")
    if [[ $cur != "$h" ]]; then err "CHANGED: $rel"; bad=$((bad+1)); else ok "$rel"; fi
  done < "$plain"
  rm -f "$st" "$plain"
  (( bad == 0 )) || die "$bad of $n file(s) no longer match the attested state"
  ok "All $n files match the attested state"
}

# =============================================================================
# Backup and restore of the working folder
# =============================================================================
# Restorable point-in-time copy of $ROOT (keys, attestation, pins, state, TFTP
# files, configs). Rebuildable bulk (extracted http/, src/, run/) is skipped, and
# downloads/ only with BACKUP_DL=1. Each archive gets a SHA-256 sidecar.
backup_fingerprint() {
  local base; base=$(basename "$ROOT")
  [[ -d $ROOT ]] || return 0
  ( cd "$(dirname "$ROOT")" && find "$base" \
      \( -path "$base/http" -o -path "$base/run" -o -path "$base/src" \
         -o -path "$base/state/lock.d" -o -path "$base/state/undo.d" \) -prune -o \
      -type f ! -name '*.log' ! -name '*.log.*' ! -name '*.tmp' ! -name '*.part' ! -name 'last-serve' ! -name 'offsite.status' \
      -exec stat -c '%n %s %Y' {} + 2>/dev/null ) \
    | { if (( ${BACKUP_DL:-0} )); then cat; else grep -v "^$base/downloads/" ; fi; } \
    | grep -v "^$(basename "$BACKUP_DIR")/" | LC_ALL=C sort | sha256sum | cut -d' ' -f1
}
BACKUP_FP_FILE="$BACKUP_DIR/.last-fingerprint"

backup_create() {
  local label=${1:-manual} base parent ts out
  need tar; need sha256sum
  [[ -d $ROOT ]] || die "Nothing to back up: $ROOT does not exist"
  base=$(basename "$ROOT"); parent=$(dirname "$ROOT")
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out="$BACKUP_DIR/netboot-$label-$ts.tar.gz"
  ( umask 077; mkdir -p "$BACKUP_DIR" ) || die "Cannot create $BACKUP_DIR"
  local ex=(--exclude="$base/http" --exclude="$base/run" --exclude="$base/src")
  (( BACKUP_DL )) || ex+=(--exclude="$base/downloads")
  case "$(readlink -f "$BACKUP_DIR")/" in "$(readlink -f "$ROOT")"/*) ex+=(--exclude="$base/${BACKUP_DIR#"$ROOT"/}") ;; esac
  info "Backing up $ROOT -> $out"
  if ! ( umask 077; tar -C "$parent" -czpf "$out.part" "${ex[@]}" "$base" ) 2>/dev/null; then
    rm -f "$out.part"
    die "Backup failed (unreadable files? run: sudo chown -R \$(id -u) $ROOT)."
  fi
  tar -tzf "$out.part" >/dev/null 2>&1 || { rm -f "$out.part"; die "Backup archive failed its read-back test"; }
  mv -f "$out.part" "$out"
  ( cd "$BACKUP_DIR" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256" )
  printf 'version=%s\ncreated=%s\ndistro=%s\narch=%s\nfiles=%s\n' "$SCRIPT_VERSION" "$(now_iso)" "$DISTRO" "$TARGET_ARCH" \
    "$(tar -tzf "$out" | grep -vc '/$' || true)" > "$out.meta"
  chmod 600 "$out" "$out.sha256" 2>/dev/null || true
  ok "Backup written: $out ($(file_size "$out") bytes)"
  backup_fingerprint > "$BACKUP_FP_FILE" 2>/dev/null || true
  backup_prune
  backup_upload "$out"
}

# Builds the unofficial Terabox CLI (fcr--/tbc) at a pinned commit. It talks only to
# www.terabox.com (checked in the source at that commit) and needs your ndus cookie.
terabox_install() {
  need git; need go
  local d="$SRC_DIR/tbc" rev
  mkdir -p "$SRC_DIR"
  [[ -d $d/.git ]] || git clone -q "$TBC_REPO" "$d" || die "Could not clone $TBC_REPO"
  git -C "$d" fetch -q origin "$TBC_COMMIT" 2>/dev/null || git -C "$d" fetch -q origin || true
  git -C "$d" checkout -q "$TBC_COMMIT" || die "Pinned commit $TBC_COMMIT not found"
  rev=$(git -C "$d" rev-parse HEAD)
  [[ $rev == "$TBC_COMMIT" ]] || die "Checked-out commit $rev does not match the pin"
  ( cd "$d" && go build -o "$SRC_DIR/tbc-bin" ./cmd/tbc ) || die "go build failed (needs Go 1.24 or newer)"
  ok "Terabox CLI built at ${TBC_COMMIT:0:12}: $SRC_DIR/tbc-bin"
  info "Save your ndus cookie to a private file, then: TERABOX_COOKIE_FILE=FILE $0 backup"
}

terabox_cmd() {
  local bin=${TBC_BIN:-$SRC_DIR/tbc-bin}
  [[ -x $bin ]] || return 1
  if [[ -n $TERABOX_COOKIE_FILE ]]; then
    [[ -s $TERABOX_COOKIE_FILE ]] || return 1
    chmod 600 "$TERABOX_COOKIE_FILE" 2>/dev/null || true
    printf '%q -c %q put -d %q' "$bin" "$TERABOX_COOKIE_FILE" "$TERABOX_DIR"
  elif [[ -n ${TERABOX_COOKIE:-} ]]; then
    printf '%q put -d %q' "$bin" "$TERABOX_DIR"
  else
    return 1
  fi
}

# Optional offsite copy. The archive holds the attestation GPG key and CA key, so it
# is encrypted first and nothing is uploaded without a passphrase file. A failure here
# only warns: the verified local backup already exists.
# Google One storage is Google Drive storage. Uses rclone's official Drive backend:
# create a remote once with `rclone config` (type "drive", scope drive.file), then set
# GDRIVE_REMOTE=NAME:folder, for example gdrive:netboot-backups.
gdrive_cmd() {
  [[ -n $GDRIVE_REMOTE ]] || return 1
  command -v rclone >/dev/null 2>&1 || { warn "GDRIVE_REMOTE is set but rclone is not installed (Termux: pkg install rclone)"; return 1; }
  printf 'rclone copy --retries 3 -- "$1" %q' "$GDRIVE_REMOTE"
}

backup_upload() {
  local f=$1 enc="$1.gpg" c
  local -a labels=() cmds=()
  if [[ -n $BACKUP_UPLOAD_CMD ]]; then labels+=("custom"); cmds+=("$BACKUP_UPLOAD_CMD \"\$1\""); fi
  if c=$(terabox_cmd); then labels+=("Terabox"); cmds+=("$c \"\$1\""); fi
  if c=$(gdrive_cmd); then labels+=("Google One (Drive)"); cmds+=("$c"); fi
  (( ${#cmds[@]} )) || return 0
  if [[ -z $BACKUP_GPG_PASSFILE || ! -s $BACKUP_GPG_PASSFILE ]]; then
    warn "Offsite upload is configured but BACKUP_GPG_PASSFILE is missing or empty. Not uploading an unencrypted archive."
    return 0
  fi
  need gpg
  rm -f "$enc"
  if ! ( umask 077; gpg --batch --no-tty --yes --pinentry-mode loopback --passphrase-file "$BACKUP_GPG_PASSFILE" \
         --symmetric --cipher-algo AES256 --output "$enc" "$f" ) >/dev/null 2>&1; then
    rm -f "$enc"; warn "Encryption failed. Offsite upload skipped."; return 0
  fi
  local i good="" badl=""
  for i in "${!cmds[@]}"; do
    info "Uploading $(basename "$enc") to ${labels[$i]}"
    if bash -c "${cmds[$i]}" _ "$enc"; then
      ok "${labels[$i]} upload done"; good+="${good:+, }${labels[$i]}"
    else
      warn "${labels[$i]} upload failed. Local backup is intact: $f"; badl+="${badl:+, }${labels[$i]}"
    fi
  done
  rm -f "$enc"
  printf '%s %s%s\n' "$(now_iso)" "${good:+OK: $good}" "${badl:+ FAILED: $badl}" | atomic_write "$STATE/offsite.status" || true
}

backup_prune() {
  [[ $BACKUP_KEEP =~ ^[0-9]+$ ]] && (( BACKUP_KEEP > 0 )) || return 0
  local f n=0
  while IFS= read -r f; do
    n=$((n+1))
    if (( n > BACKUP_KEEP )); then rm -f -- "$f" "$f.sha256" "$f.meta"; fi
  done <<<"$(ls -1t "$BACKUP_DIR"/netboot-*.tar.gz 2>/dev/null || true)"
  return 0
}

backup_list() {
  ls -1t "$BACKUP_DIR"/netboot-*.tar.gz 2>/dev/null || { info "No backups in $BACKUP_DIR"; return 0; }
}

backup_verify() {
  local f=$1
  [[ -f $f ]] || die "No such backup: $f"
  [[ -f $f.sha256 ]] || die "Missing checksum file: $f.sha256"
  ( cd "$(dirname "$f")" && sha256sum -c "$(basename "$f").sha256" >/dev/null 2>&1 ) \
    || die "Backup checksum mismatch: $f"
  tar -tzf "$f" >/dev/null 2>&1 || die "Backup archive is unreadable: $f"
}

# Runs before anything that can change or remove served state.
auto_backup() {
  [[ $AUTO_BACKUP == 1 ]] || return 0      # backups happen only when you ask for them
  [[ -d $ROOT ]] || return 0
  local now last
  now=$(backup_fingerprint 2>/dev/null || true)
  last=$(cat "$BACKUP_FP_FILE" 2>/dev/null || true)
  if [[ -n $now && $now == "$last" ]] && compgen -G "$BACKUP_DIR/netboot-*.tar.gz" >/dev/null; then
    ok "Nothing has changed since the last backup. Skipping it."
    return 0
  fi
  # A backup is a safety net, never a gate: if it cannot finish, say so and carry on.
  if ! ( backup_create "auto-$1" ); then
    warn "The automatic backup did not finish, so I am continuing without it. Fix it later with: $0 backup   (or turn it off: $0 backup-auto off)"
  fi
  return 0
}

# Turn the automatic backup on or off for good (saved in the settings file)
backup_auto_cmd() {
  case "${1:-}" in
    on)  save_setting AUTO_BACKUP 1 && ok "Automatic backups are ON: one is taken before serve or clean, only when something changed." ;;
    off) save_setting AUTO_BACKUP 0 && ok "Automatic backups are OFF (the default). Take one yourself any time with: $0 backup" ;;
    *)   info "Backups are $([[ $AUTO_BACKUP == 1 ]] && echo "AUTOMATIC (before serve and clean)" || echo "ONLY WHEN YOU ASK (the default)"). Take one: $0 backup   |   Automatic: $0 backup-auto on" ;;
  esac
}

restore() {
  local f=${1:-} stage base parent top n
  [[ -n $f ]] || { backup_list; die "Usage: $0 restore ARCHIVE [--dry-run]   (a file from the list above)"; }
  [[ -f $f ]] || f="$BACKUP_DIR/$f"
  need tar
  backup_verify "$f"
  base=$(basename "$ROOT"); parent=$(dirname "$ROOT")
  if [[ ${DRY_RUN:-0} == 1 ]]; then
    info "Dry run: restoring $(basename "$f") would replace these items in $ROOT (nothing is changed):"
    tar -tzf "$f" | awk -F/ -v b="$base" 'NF>=2 && $1==b && $2!="" {print $2}' | sort -u | sed 's/^/    /'
    [[ -f $f.meta ]] && sed 's/^/    /' "$f.meta"
    return 0
  fi
  kill_servers
  [[ -d $ROOT ]] && backup_create "pre-restore"
  stage="$ROOT.restore.NEW"
  rm -rf "$stage"; mkdir -p "$stage"
  if ! tar -C "$stage" -xzpf "$f"; then
    rm -rf "$stage"; die "Restore archive could not be unpacked. Nothing was changed."
  fi
  [[ -d $stage/$base ]] || { rm -rf "$stage"; die "This archive was not made from a folder named '$base'. Nothing was changed."; }
  warn "Restoring $(basename "$f") into $ROOT (downloads and extracted files stay as they are)"
  run_root "chown -R $(id -u):$(id -g) '$ROOT'" >/dev/null 2>&1 || true
  mkdir -p "$ROOT"
  n=0
  for top in "$stage/$base"/* "$stage/$base"/.[!.]*; do
    [[ -e $top ]] || continue
    if [[ $(basename "$top") == state ]]; then
      # state holds the live lock and undo journal: copy over it instead of replacing the folder
      rm -rf "$top/lock.d" "$top/undo.d"
      mkdir -p "$ROOT/state"; cp -af "$top"/. "$ROOT/state"/
    elif [[ -d $top ]]; then
      atomic_dir_swap "$top" "$ROOT/$(basename "$top")" || { rm -rf "$stage"; die "Could not swap in $(basename "$top"). Your previous state is in the pre-restore backup in $BACKUP_DIR."; }
    else
      mv -f "$top" "$ROOT/$(basename "$top")"
    fi
    n=$((n+1))
  done
  rm -rf "$stage"
  ok "Restored $n item(s). Run: $0 status, then $0 go"
}

# =============================================================================
# Serving
# =============================================================================
require_ready() {
  [[ -n $DNSMASQ && -x $DNSMASQ ]] || die "dnsmasq not found. Run: $0 deps"
  [[ -f $DNSMASQ_CONF ]] || die "Not configured. Run: $0 --distro $DISTRO --arch $TARGET_ARCH configure"
  require_http_ready
}

require_http_ready() {
  [[ -n $PYTHON ]] || die "python3 not found. Run: $0 deps"
  [[ -f $LIB/httpd.py ]] || die "HTTP server is not prepared. Run: $0 --distro $DISTRO --arch $TARGET_ARCH configure"
  load_layout
  if [[ $BOOT_LOADER == shim ]]; then
    shim_ready || die "$E_ENV" "Ubuntu's signed boot files are missing. Run: $0 shim-fetch"
  else
    require_ipxe_matches_ca
  fi
}

next_ip_rule_pref() {
  local p rules exclude=${1:-}
  rules=$(ip_q -4 rule show) || return 1
  for ((p=8900; p<10000; p++)); do
    [[ $p == "$exclude" ]] && continue
    if ! grep -qE "^[[:space:]]*$p:" <<<"$rules"; then printf '%s' "$p"; return 0; fi
  done
  return 1
}

setup_direct() {
  local ip=${DIRECT_CIDR%/*} link_info addr_missing=0 link_was_up=0
  local from_pref="" to_pref="" rule_output
  local -a undo_steps=()
  [[ $DIRECT_CIDR =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}/(0|[1-9][0-9]?)$ ]] || die "$E_USAGE" "Invalid DIRECT_CIDR: $DIRECT_CIDR"
  ip_to_int "$ip" >/dev/null
  if ! ip_q -4 -o addr show dev "$IFACE" | grep -Fq "inet $DIRECT_CIDR"; then
    addr_missing=1
    undo_steps+=("ip -4 addr del '$DIRECT_CIDR' dev '$IFACE' 2>/dev/null || true")
    info "Assigning $DIRECT_CIDR to $IFACE"
  fi
  link_info=$(ip_q -o link show dev "$IFACE" | head -n1 || true)
  if ! grep -qE '<[^>]*[,<]UP([,>])' <<<"$link_info"; then
    link_was_up=0
    undo_steps+=("ip link set dev '$IFACE' down 2>/dev/null || true")
  else
    link_was_up=1
  fi

  if (( IS_ANDROID )); then
    # Only add rules we own, at currently-unused priorities; never delete a
    # pre-existing Android or administrator rule during rollback.
    rule_output=$(ip_q -4 rule show) || rule_output=""
    if ! grep -Fq "from $ip lookup main" <<<"$rule_output"; then
      from_pref=$(next_ip_rule_pref) || die "$E_ENV" "No free IPv4 policy-rule priority is available for the USB link."
      undo_steps+=("ip -4 rule del from '$ip' lookup main pref '$from_pref' 2>/dev/null || true")
    fi
    if ! grep -Fq "to $NET/$PREFIX_LEN lookup main" <<<"$rule_output"; then
      to_pref=$(next_ip_rule_pref "$from_pref") || die "$E_ENV" "No free IPv4 policy-rule priority is available for the USB subnet."
      undo_steps+=("ip -4 rule del to '$NET/$PREFIX_LEN' lookup main pref '$to_pref' 2>/dev/null || true")
    fi
  fi

  if ((${#undo_steps[@]})); then
    local undo="set -e; "
    local step
    for step in "${undo_steps[@]}"; do undo+="$step; "; done
    if (( addr_missing )); then
      undo+="if ip -4 -o addr show dev '$IFACE' 2>/dev/null | grep -Fq 'inet $DIRECT_CIDR'; then exit 1; fi; "
    fi
    if [[ -n $from_pref ]]; then
      undo+="if ip -4 rule show 2>/dev/null | grep -Fq 'from $ip lookup main'; then exit 1; fi; "
    fi
    if [[ -n $to_pref ]]; then
      undo+="if ip -4 rule show 2>/dev/null | grep -Fq 'to $NET/$PREFIX_LEN lookup main'; then exit 1; fi; "
    fi
    if (( ! link_was_up )); then
      undo+="if ip -o link show dev '$IFACE' 2>/dev/null | grep -qE '<[^>]*[,<]UP([,>])'; then exit 1; fi; "
    fi
    undo+="exit 0"
    JID_DIRECT=$(journal_push "$undo")
  fi

  run_root "ip link set dev '$IFACE' up" || die "$E_ENV" "Could not bring $IFACE up."
  (( addr_missing )) && run_root "ip -4 addr add '$DIRECT_CIDR' dev '$IFACE'" || true
  if (( addr_missing )) && ! ip_q -4 -o addr show dev "$IFACE" | grep -Fq "inet $DIRECT_CIDR"; then
    die "$E_ENV" "Could not assign $DIRECT_CIDR to $IFACE."
  fi
  if (( IS_ANDROID )); then
    [[ -z $from_pref ]] || run_root "ip -4 rule add from '$ip' lookup main pref '$from_pref'" || die "$E_ENV" "Could not add the isolated source route rule."
    [[ -z $to_pref ]] || run_root "ip -4 rule add to '$NET/$PREFIX_LEN' lookup main pref '$to_pref'" || die "$E_ENV" "Could not add the isolated subnet route rule."
  fi
}

teardown_direct() {
  [[ -n ${JID_DIRECT:-} ]] || return 0
  journal_apply "$JID_DIRECT" || return 1
  JID_DIRECT=""
}

power_save_off() {
  if (( IS_ANDROID )); then
    JID_POWER=$(journal_push "if command -v iw >/dev/null 2>&1 && iw dev '$IFACE' set power_save on 2>/dev/null; then exit 0; fi; cmd wifi force-hi-perf-mode disabled 2>/dev/null")
    if run_root "command -v iw >/dev/null 2>&1 && iw dev $IFACE set power_save off" >/dev/null 2>&1; then
      ok "Wi-Fi power save disabled on $IFACE (iw)"; return 0
    fi
    if run_root "cmd wifi force-hi-perf-mode enabled" >/dev/null 2>&1; then
      ok "Wi-Fi high-performance mode enabled"; return 0
    fi
    warn "Could not change Wi-Fi power save. Recovery record retained in case the setting changed partially; keep the screen on and Termux set to unrestricted battery use."
  fi
}

power_save_restore() {
  [[ -n $JID_POWER ]] || return 0
  journal_apply "$JID_POWER" || return 1
  JID_POWER=""
}

kill_servers() {
  if [[ -n $SERVE_HTTP_PID ]]; then kill "$SERVE_HTTP_PID" 2>/dev/null || true; fi
  pkill -f "$LIB/httpd.py" 2>/dev/null || true
  if [[ -s $RUN/dnsmasq.pid ]]; then
    run_root "kill \$(cat '$RUN/dnsmasq.pid') 2>/dev/null; rm -f '$RUN/dnsmasq.pid'" >/dev/null 2>&1 || true
  fi
  run_root "pkill -f '$DNSMASQ_CONF'" >/dev/null 2>&1 || true
}

# =============================================================================
# USB drive mode: the phone shows the verified ISO to a PC as a read-only USB drive.
# No network, router or Ethernet needed. Needs root and a kernel with USB mass storage.
# =============================================================================
USB_CFG_EXPLICIT=0
[[ -n ${USB_CFG:-} ]] && USB_CFG_EXPLICIT=1
USB_CFG="${USB_CFG:-/config/usb_gadget}"          # the configfs gadget folder (override only for tests)
USB_UDC_DIR="${USB_UDC_DIR:-/sys/class/udc}"
USB_KCONFIG="${USB_KCONFIG:-/proc/config.gz}"
USB_CDROM="${USB_CDROM:-0}"                       # 0: looks like a USB drive (best for hybrid ISOs). 1: looks like a CD drive
USB_GNAME="netboot-android"
USB_NET_GNAME="netboot-rndis"
USB_GADGET_VID="${USB_GADGET_VID:-}"
USB_GADGET_PID="${USB_GADGET_PID:-}"
USB_NET_DEV_MAC="${USB_NET_DEV_MAC:-02:4e:42:00:00:01}"
USB_NET_HOST_MAC="${USB_NET_HOST_MAC:-02:4e:42:00:00:02}"
JID_USB=""
JID_USB_NET=""
USB_BOOT_PREV_CFG=""
USB_BOOT_PREV_CFG_CAPTURED=0
USB_BOOT_BINDINGS=""
USB_BOOT_OWN_G=""
USB_BOOT_REUSE_G=""
USB_BOOT_REUSE_CFG=""
USB_BOOT_RESTORE_SELINUX=0

usb_udc() { ls -1 "$USB_UDC_DIR" 2>/dev/null | head -n1; }

usb_prepare_configfs() {
  local candidate mount_root=/sys/kernel/config jid
  [[ $USB_CFG =~ ^(/[A-Za-z0-9._-]+)+$ ]] || die "$E_USAGE" "USB_CFG must be an absolute, simple configfs path."
  [[ $USB_UDC_DIR =~ ^(/[A-Za-z0-9._-]+)+$ ]] || die "$E_USAGE" "USB_UDC_DIR must be an absolute, simple sysfs path."
  [[ $USB_KCONFIG =~ ^(/[A-Za-z0-9._-]+)+$ ]] || die "$E_USAGE" "USB_KCONFIG must be an absolute, simple kernel-config path."
  [[ $USB_CDROM =~ ^[01]$ ]] || die "$E_USAGE" "USB_CDROM must be 0 or 1."
  if (( USB_CFG_EXPLICIT )); then
    run_root "[ -d '$USB_CFG' ]" >/dev/null 2>&1 || die "$E_ENV" "Configured USB_CFG does not exist: $USB_CFG"
    return 0
  fi
  for candidate in "$USB_CFG" /sys/kernel/config/usb_gadget /config/usb_gadget; do
    if run_root "[ -d '$candidate' ]" >/dev/null 2>&1; then USB_CFG=$candidate; return 0; fi
  done
  if ! run_root "mountpoint -q '$mount_root'" >/dev/null 2>&1; then
    jid=$(journal_push "if mountpoint -q '$mount_root'; then umount '$mount_root'; fi; ! mountpoint -q '$mount_root'")
    run_root "mkdir -p '$mount_root' && mount -t configfs none '$mount_root'" >/dev/null 2>&1 || {
      journal_apply "$jid" >/dev/null 2>&1 || true
      die "$E_ENV" "Could not mount configfs at $mount_root."
    }
  fi
  USB_CFG="$mount_root/usb_gadget"
  run_root "[ -d '$USB_CFG' ]" >/dev/null 2>&1 || die "$E_ENV" "USB gadget configfs is unavailable at $USB_CFG."
}

usb_check() {
  local udc cfg=no msc="unknown"
  udc=$(run_root "ls -1 '$USB_UDC_DIR' 2>/dev/null | head -n1" 2>/dev/null || true)
  run_root "[ -d '$USB_CFG' ]" >/dev/null 2>&1 && cfg=yes
  if run_root "zcat '$USB_KCONFIG' 2>/dev/null | grep -qE '^CONFIG_USB_CONFIGFS_MASS_STORAGE=[ym]'" >/dev/null 2>&1; then msc=yes
  elif run_root "[ -r '$USB_KCONFIG' ]" >/dev/null 2>&1; then msc=no; fi
  [[ $cfg == yes ]] && ok "USB gadget folder found: $USB_CFG" || err "No USB gadget folder ($USB_CFG). This phone cannot act as a USB drive."
  [[ -n $udc ]]     && ok "USB controller: $udc" || info "No USB controller is listed yet. That is normal until the cable is plugged in: it will be picked up when it appears."
  case $msc in
    yes)     ok "Kernel supports USB mass storage" ;;
    no)      err "Kernel says it has no USB mass storage support" ;;
    unknown) info "Could not read the kernel config. It may still work; the start will tell." ;;
  esac
  [[ $cfg == yes && $msc != no ]]
}

usb_boot_stop() {
  [[ -n $JID_USB ]] || return 0
  journal_apply "$JID_USB" || return 1
  JID_USB=""
}

usb_cleanup() {
  local rc=$? recovery_ok=1
  trap - EXIT
  trap - INT TERM HUP
  set +e
  journal_replay || recovery_ok=0
  (( IS_TERMUX )) && termux-wake-unlock 2>/dev/null || true
  release_lock
  echo
  if (( recovery_ok )) && [[ $(journal_count) == 0 ]]; then
    info "USB drive mode stopped. The phone's previous USB state is restored."
  else
    warn "USB recovery is incomplete. Records were retained; run '$0 heal' or '$0 usb-boot stop'."
  fi
  exit "$rc"
}

usb_boot_undo_command() {
  local undo="set -e; " bound_g bound_udc
  if [[ -n $USB_BOOT_OWN_G ]]; then
    undo+="echo '' > '$USB_BOOT_OWN_G/UDC' 2>/dev/null || true; rm -f '$USB_BOOT_OWN_G/configs/c.1/mass_storage.0'; rm -rf '$USB_BOOT_OWN_G'; "
  fi
  if [[ -n $USB_BOOT_REUSE_G && -n $USB_BOOT_REUSE_CFG ]]; then
    undo+="echo '' > '$USB_BOOT_REUSE_G/UDC' 2>/dev/null || true; rm -f '$USB_BOOT_REUSE_CFG/f_nb'; rm -rf '$USB_BOOT_REUSE_G/functions/mass_storage.nb0'; "
  fi
  if (( USB_BOOT_PREV_CFG_CAPTURED )); then
    undo+="setprop sys.usb.config '$USB_BOOT_PREV_CFG'; i=0; while [ \"\$(getprop sys.usb.config 2>/dev/null)\" != '$USB_BOOT_PREV_CFG' ] && [ \"\$i\" -lt 10 ]; do sleep 1; i=\$((i+1)); done; [ \"\$(getprop sys.usb.config 2>/dev/null)\" = '$USB_BOOT_PREV_CFG' ]; "
  fi
  while IFS='|' read -r bound_g bound_udc; do
    [[ -n $bound_g && -n $bound_udc ]] || continue
    undo+="if [ -f '$bound_g/UDC' ]; then cur=\$(cat '$bound_g/UDC' 2>/dev/null); if [ -z \"\$cur\" ]; then echo '$bound_udc' > '$bound_g/UDC'; fi; [ \"\$(cat '$bound_g/UDC' 2>/dev/null)\" = '$bound_udc' ]; else exit 1; fi; "
  done <<<"$USB_BOOT_BINDINGS"
  if (( USB_BOOT_RESTORE_SELINUX )); then undo+="setenforce 1; [ \"\$(getenforce 2>/dev/null)\" = Enforcing ]; "; fi
  [[ -z $USB_BOOT_OWN_G ]] || undo+="[ ! -e '$USB_BOOT_OWN_G' ]; "
  [[ -z $USB_BOOT_REUSE_CFG ]] || undo+="[ ! -e '$USB_BOOT_REUSE_CFG/f_nb' ] && [ ! -e '$USB_BOOT_REUSE_G/functions/mass_storage.nb0' ]; "
  (( ! USB_BOOT_PREV_CFG_CAPTURED )) || undo+="[ \"\$(getprop sys.usb.config 2>/dev/null)\" = '$USB_BOOT_PREV_CFG' ]; "
  undo+="exit 0"
  printf '%s' "$undo"
}

# What the phone itself says about why the USB gadget was refused (shown only after a failure)
usb_diag() {
  local line
  info "SELinux now: $(run_root 'getenforce' 2>/dev/null || echo unknown)   root context: $(run_root 'id -Z' 2>/dev/null || echo unknown)"
  info "Kernel: $(uname -r)"
  info "Gadgets present: $(run_root "ls '$USB_CFG'" 2>/dev/null | tr '\n' ' ')"
  info "Functions the kernel offers: $(run_root "ls '$USB_CFG/$USB_GNAME/functions' 2>/dev/null; zcat '$USB_KCONFIG' 2>/dev/null | grep -E 'CONFIGFS_(MASS_STORAGE|F_FS|ECM|RNDIS|NCM)=' | tr '\n' ' '" 2>/dev/null)"
  info "Kernel messages about it (last lines):"
  run_root "dmesg 2>/dev/null | grep -iE 'avc|gadget|configfs|mass_storage|fsg|usb_cfg|denied' | tail -n 12" 2>/dev/null | sed 's/^/    /' || true
}

# Creates the gadget folders and points them at the ISO; does not connect it to the USB port yet.
usb_prepare_gadget() {
  local g_path=$1 vid=$2 pid=$3
  rm -f "$RUN/usb.ok"
  run_root "set -e
G='$g_path'
mkdir -p \"\$G\"
echo '0x$vid' > \"\$G/idVendor\"; echo '0x$pid' > \"\$G/idProduct\"
mkdir -p \"\$G/strings/0x409\"
echo 'netboot-android' > \"\$G/strings/0x409/manufacturer\"
echo '$DISTRO live drive' > \"\$G/strings/0x409/product\"
echo '0001' > \"\$G/strings/0x409/serialnumber\"
mkdir -p \"\$G/configs/c.1/strings/0x409\"
echo 'mass storage' > \"\$G/configs/c.1/strings/0x409/configuration\"
mkdir -p \"\$G/functions/mass_storage.0\"
F=\"\$G/functions/mass_storage.0/lun.0\"
mkdir -p \"\$F\"
echo 1 > \"\$F/ro\"
echo '$USB_CDROM' > \"\$F/cdrom\"
echo '$ISO' > \"\$F/file\"
ln -sf \"\$G/functions/mass_storage.0\" \"\$G/configs/c.1/mass_storage.0\"" >/dev/null 2>"$RUN/usb.err" && : > "$RUN/usb.ok"
  [[ -e $RUN/usb.ok ]]
}

# Second way, if the phone refuses a gadget of our own: add the drive to the gadget Android already runs,
# the same way Android's own init scripts do (their folder names, our function name).
USB_REUSE_G=""
USB_REUSE_CFGDIR=""
usb_prepare_reuse() {
  local cfgdir
  rm -f "$RUN/usb.ok"
  cfgdir=$(run_root "ls -d '$USB_CFG'/*/configs/* 2>/dev/null | grep -v '/$USB_GNAME/' | head -n1" 2>/dev/null || true)
  [[ -n $cfgdir ]] || { echo "the phone has no USB setup of its own to reuse" > "$RUN/usb.err"; return 1; }
  [[ $cfgdir == "$USB_CFG/"* && $cfgdir =~ ^(/[A-Za-z0-9._-]+)+$ ]] || { echo "Android returned an unexpected configfs path" > "$RUN/usb.err"; return 1; }
  USB_REUSE_G=${cfgdir%/configs/*}
  USB_REUSE_CFGDIR=$cfgdir
  [[ $USB_REUSE_G =~ ^(/[A-Za-z0-9._-]+)+$ ]] || { echo "Android returned an unexpected gadget path" > "$RUN/usb.err"; return 1; }
  run_root "[ ! -e '$cfgdir/f_nb' ] && [ ! -L '$cfgdir/f_nb' ] && [ ! -e '$USB_REUSE_G/functions/mass_storage.nb0' ]" >/dev/null 2>&1 || {
    echo "Android's existing gadget already uses one of the script's reserved paths" > "$RUN/usb.err"; return 1;
  }
  USB_BOOT_REUSE_G=$USB_REUSE_G
  USB_BOOT_REUSE_CFG=$USB_REUSE_CFGDIR
  journal_replace "$JID_USB" "$(usb_boot_undo_command)" || { echo "could not durably record rollback for Android's existing gadget" > "$RUN/usb.err"; return 1; }
  run_root "set -e
G='$USB_REUSE_G'
mkdir -p \"\$G/functions/mass_storage.nb0\"
F=\"\$G/functions/mass_storage.nb0/lun.0\"
mkdir -p \"\$F\"
echo 1 > \"\$F/ro\"
echo '$USB_CDROM' > \"\$F/cdrom\"
echo '$ISO' > \"\$F/file\"
ln -sf \"\$G/functions/mass_storage.nb0\" '$cfgdir/f_nb'" >/dev/null 2>"$RUN/usb.err" && : > "$RUN/usb.ok"
  [[ -e $RUN/usb.ok ]]
}

usb_boot_start() {
  local udc prev_cfg bindings g_path size_mb vid pid bound_g bound_udc
  (( IS_PROOT )) && die "$E_ENV" "You are inside proot. Leave it ('exit') and run this in Termux."
  [[ -s $ISO ]] || die "$E_ENV" "No ISO downloaded yet. Run: $0 fetch"
  iso_is_verified || die "$E_INTEGRITY" "The ISO is not marked as verified. Run: $0 fetch (it checks the signature and checksum first)"
  trap usb_cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  usb_prepare_configfs
  if [[ $DISTRO == windows || $DISTRO == win11 ]]; then USB_CDROM=1; fi
  usb_check || die "$E_ENV" "This phone cannot act as a USB drive (see above)."
  mkdir -p "$RUN"
  udc=$(run_root "ls -1 '$USB_UDC_DIR' 2>/dev/null | head -n1" 2>/dev/null || true)
  g_path="$USB_CFG/$USB_GNAME"
  run_root "[ ! -e '$g_path' ]" >/dev/null 2>&1 || die "$E_BUSY" "USB gadget path already exists: $g_path. It was not changed; recover a recorded run with '$0 usb-boot stop'."
  vid=${USB_GADGET_VID:-$(usb_net_prop ro.usb.vid sys.usb.vid vendor.usb.vid ro.boot.usb.vendorid || true)}
  pid=${USB_GADGET_PID:-$(usb_net_prop ro.usb.pid sys.usb.pid vendor.usb.pid ro.boot.usb.productid || true)}
  [[ $vid =~ ^(0[xX])?[[:xdigit:]]{4}$ && $pid =~ ^(0[xX])?[[:xdigit:]]{4}$ ]] || \
    die "$E_ENV" "Could not read valid Android USB VID/PID. Set USB_GADGET_VID and USB_GADGET_PID to this device's own IDs; vendor IDs will not be impersonated."
  vid=${vid#0x}; vid=${vid#0X}; pid=${pid#0x}; pid=${pid#0X}
  prev_cfg=$(run_root "getprop sys.usb.config 2>/dev/null" 2>/dev/null) || die "$E_ENV" "Could not read Android's current USB configuration; refusing to change it."
  [[ $prev_cfg =~ ^[A-Za-z0-9_,.-]*$ ]] || die "$E_ENV" "Unexpected sys.usb.config value; refusing to change it."
  bindings=$(run_root "for g in '$USB_CFG'/*; do [ -f \"\$g/UDC\" ] || continue; u=\$(cat \"\$g/UDC\" 2>/dev/null); [ -z \"\$u\" ] || printf '%s|%s\\n' \"\$g\" \"\$u\"; done" 2>/dev/null || true)
  while IFS='|' read -r bound_g bound_udc; do
    [[ -n $bound_g && -n $bound_udc ]] || continue
    [[ $bound_g == "$USB_CFG/"* && $bound_g =~ ^(/[A-Za-z0-9._-]+)+$ && ${bound_g##*/} =~ ^[A-Za-z0-9_.-]+$ && $bound_udc =~ ^[A-Za-z0-9_.-]+$ ]] || \
      die "$E_ENV" "Android returned an unexpected active USB gadget binding; refusing to take over the port."
  done <<<"$bindings"
  USB_BOOT_PREV_CFG=$prev_cfg
  USB_BOOT_PREV_CFG_CAPTURED=1
  USB_BOOT_BINDINGS=$bindings
  USB_BOOT_OWN_G=$g_path
  USB_BOOT_REUSE_G=""; USB_BOOT_REUSE_CFG=""
  USB_BOOT_RESTORE_SELINUX=0
  JID_USB=$(journal_push "$(usb_boot_undo_command)")
  (( IS_TERMUX )) && { termux-wake-lock 2>/dev/null || true; }

  info "Switching the phone's USB port to drive mode (USB file transfer and adb pause until you stop)"
  run_root "setprop sys.usb.config none 2>/dev/null; sleep 1; [ \"\$(getprop sys.usb.config 2>/dev/null)\" = none ]" >/dev/null 2>&1 || die "$E_ENV" "Android did not release its current USB configuration."
  while IFS='|' read -r bound_g bound_udc; do
    [[ -n $bound_g && -n $bound_udc ]] || continue
    run_root "if [ -f '$bound_g/UDC' ] && [ \"\$(cat '$bound_g/UDC' 2>/dev/null)\" = '$bound_udc' ]; then echo '' > '$bound_g/UDC'; fi; [ -z \"\$(cat '$bound_g/UDC' 2>/dev/null)\" ]" >/dev/null 2>&1 || die "$E_ENV" "Could not safely unbind the previous USB gadget at $bound_g."
  done <<<"$bindings"

  if ! usb_prepare_gadget "$g_path" "$vid" "$pid"; then
    local why; why=$(tr '\n' ' ' < "$RUN/usb.err" 2>/dev/null | cut -c1-240)
    if [[ $why == *"not permitted"* || $why == *"ermission denied"* ]] && (( IS_ANDROID )) && [[ $(run_root "getenforce" 2>/dev/null) == Enforcing ]]; then
      warn "Android's SELinux blocked this step ($why)"
      info "Usual fix: let SELinux be permissive only while the USB drive is on. It is switched back automatically when you stop."
      if ask_yn "Allow SELinux permissive for this USB session?" n; then
        USB_BOOT_RESTORE_SELINUX=1
        journal_replace "$JID_USB" "$(usb_boot_undo_command)" || die "$E_ENV" "Could not durably record SELinux rollback."
        run_root "setenforce 0" >/dev/null 2>&1 || die "$E_ENV" "Could not change SELinux on this phone."
        usb_prepare_gadget "$g_path" "$vid" "$pid" || why=$(tr '\n' ' ' < "$RUN/usb.err" 2>/dev/null | cut -c1-240)
      fi
    fi
    if [[ ! -e $RUN/usb.ok ]]; then
      info "The phone refused a USB drive of our own. Trying the phone's own USB setup instead (the way Android does it)."
      if usb_prepare_reuse; then g_path=$USB_REUSE_G; ok "Using the phone's own USB setup: ${g_path##*/}"; fi
    fi
    if [[ ! -e $RUN/usb.ok ]]; then
      why="$why / second try: $(tr '\n' ' ' < "$RUN/usb.err" 2>/dev/null | cut -c1-160)"
      usb_diag
      usb_boot_stop
      die "$E_ENV" "Could not switch on USB drive mode: ${why:-unknown error}. If SELinux was already permissive, this phone's kernel or vendor setup does not allow a USB drive gadget here."
    fi
  fi
  # Everything is prepared. Connect it to the USB port now, or as soon as the port shows up (cable plugged in).
  local bind_err="" last_msg="" shown_msg="" tries=0
  while true; do
    [[ -n $udc ]] || udc=$(run_root "ls -1 '$USB_UDC_DIR' 2>/dev/null | head -n1" 2>/dev/null || true)
    if [[ -n $udc ]]; then
      if run_root "echo '$udc' > '$g_path/UDC'" >/dev/null 2>"$RUN/usb.err"; then
        [[ $(run_root "cat '$g_path/UDC'" 2>/dev/null) == "$udc" ]] && break
      fi
      bind_err=$(tr '\n' ' ' < "$RUN/usb.err" 2>/dev/null | cut -c1-160)
      tries=$((tries+1))
      (( tries < 8 )) || { usb_boot_stop; die "$E_ENV" "The USB port would not switch over (${bind_err:-no message}). Unplug the cable, run '$0 usb-boot stop', and try again."; }
      last_msg="USB port busy, retrying (${bind_err:-no message})"
    else
      last_msg="Waiting for the USB cable. Plug the phone into the PC when you are ready."
    fi
    [[ $last_msg == "$shown_msg" ]] || { info "$last_msg"; shown_msg=$last_msg; }
    sleep 2
  done

  size_mb=$(( $(file_size "$ISO") / 1048576 ))
  echo
  local secure_boot_note
  case "$DISTRO" in
    windows|win11) secure_boot_note="For unmodified Microsoft media, Secure Boot uses Microsoft's boot signature; the SHA-256 pin is separate." ;;
    ubuntu|ubuntu24) secure_boot_note="Keep Secure Boot on for Ubuntu's signed boot files." ;;
    *) secure_boot_note="Secure Boot behavior depends on this ISO and the PC's firmware." ;;
  esac
  box \
    "USB DRIVE MODE: ON" \
    "" \
    "Showing: $(basename "$ISO") (${size_mb} MB, read-only, verified)" \
    "" \
    "NOW, ON THE PC:" \
    "1. Plug the phone's USB-C cable into the PC." \
    "2. Turn the PC on and tap its boot-menu key (F12, F9, Esc, F8)." \
    "3. Choose the USB device from the list (not the hard drive)." \
    "4. $secure_boot_note" \
    "" \
    "No network is used. Press Ctrl+C here to stop and restore USB."
  local last="" st
  while true; do
    st=$(cat "$USB_UDC_DIR/$udc/state" 2>/dev/null || true)
    if [[ $st != "$last" ]]; then
      [[ $st == configured ]] && ok "The PC is connected and sees the drive"
      [[ -z $last || $st != configured ]] && info "USB state: ${st:-unknown}"
      last=$st
    fi
    sleep 2
  done
}

usb_boot() {
  case "${1:-start}" in
    check)  usb_check ;;
    stop)   journal_replay; ok "USB settings restored" ;;
    start)  usb_boot_start ;;
    *)      die "$E_USAGE" "Usage: $0 usb-boot [start|stop|check]" ;;
  esac
}

usb_netboot() {
  case "${1:-stop}" in
    stop) journal_replay; ok "Pending USB gadget/network changes restored" ;;
    *)    die "$E_USAGE" "Usage: $0 usb-netboot stop" ;;
  esac
}

usb_net_prop() {
  local key value
  for key in "$@"; do
    value=$(run_root "getprop '$key' 2>/dev/null" 2>/dev/null || true)
    if [[ -n $value ]]; then printf '%s' "$value"; return 0; fi
  done
  return 1
}

usb_net_stop() {
  [[ -n $JID_USB_NET ]] || return 0
  journal_apply "$JID_USB_NET" || return 1
  JID_USB_NET=""
}

# Optional Android USB-to-Ethernet gadget. This is never run for --help, setup,
# or normal Wi-Fi/direct serving; selecting --mode usb is the explicit opt-in.
initialize_usb_netboot_bridge() {
  local prev_cfg vid pid g_path bindings bound_g bound_udc undo
  (( IS_ANDROID )) || die "$E_ENV" "USB RNDIS gadget mode is Android-only."
  (( ! IS_PROOT )) || die "$E_ENV" "USB RNDIS gadget mode cannot run from proot; use Termux itself."
  [[ $DHCP_MODE == usb ]] || return 0
  [[ $USB_NET_IFACE =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "$E_USAGE" "Invalid USB_NET_IFACE: $USB_NET_IFACE"
  [[ $USB_CFG =~ ^(/[A-Za-z0-9._-]+)+$ ]] || die "$E_USAGE" "Invalid USB_CFG path: $USB_CFG"
  [[ $USB_UDC_DIR =~ ^(/[A-Za-z0-9._-]+)+$ ]] || die "$E_USAGE" "Invalid USB_UDC_DIR path: $USB_UDC_DIR"
  [[ $USB_NET_DEV_MAC =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ && $USB_NET_HOST_MAC =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || \
    die "$E_USAGE" "USB_NET_DEV_MAC and USB_NET_HOST_MAC must be colon-separated six-byte MAC addresses."

  usb_prepare_configfs
  g_path="$USB_CFG/$USB_NET_GNAME"
  run_root "[ ! -e '$g_path' ]" >/dev/null 2>&1 || die "$E_BUSY" "USB gadget path already exists: $g_path. It was not changed; inspect it before retrying."

  vid=${USB_GADGET_VID:-$(usb_net_prop ro.usb.vid sys.usb.vid vendor.usb.vid ro.boot.usb.vendorid || true)}
  pid=${USB_GADGET_PID:-$(usb_net_prop ro.usb.pid sys.usb.pid vendor.usb.pid ro.boot.usb.productid || true)}
  [[ $vid =~ ^(0[xX])?[[:xdigit:]]{4}$ && $pid =~ ^(0[xX])?[[:xdigit:]]{4}$ ]] || \
    die "$E_ENV" "Could not read valid Android USB VID/PID. Set USB_GADGET_VID and USB_GADGET_PID to this device's own four-digit hexadecimal IDs; the script will not impersonate another vendor."
  vid=${vid#0x}; vid=${vid#0X}; pid=${pid#0x}; pid=${pid#0X}

  IFACE=$USB_NET_IFACE
  prev_cfg=$(run_root "getprop sys.usb.config 2>/dev/null" 2>/dev/null) || die "$E_ENV" "Could not read Android's current USB configuration; refusing to change it."
  [[ $prev_cfg =~ ^[a-zA-Z0-9_,.-]*$ ]] || die "$E_ENV" "Android returned an unexpected sys.usb.config value; refusing to replace it."
  bindings=$(run_root "for g in '$USB_CFG'/*; do [ -f \"\$g/UDC\" ] || continue; u=\$(cat \"\$g/UDC\" 2>/dev/null); [ -z \"\$u\" ] || printf '%s|%s\\n' \"\$g\" \"\$u\"; done" 2>/dev/null || true)
  undo="set -e; echo '' > '$g_path/UDC' 2>/dev/null || true; rm -f '$g_path/configs/c.1/rndis.usb0'; rm -rf '$g_path'; "
  undo+="setprop sys.usb.config '$prev_cfg'; "
  undo+="i=0; while [ \"\$(getprop sys.usb.config 2>/dev/null)\" != '$prev_cfg' ] && [ \"\$i\" -lt 10 ]; do sleep 1; i=\$((i+1)); done; "
  undo+="[ \"\$(getprop sys.usb.config 2>/dev/null)\" = '$prev_cfg' ]; "
  while IFS='|' read -r bound_g bound_udc; do
    [[ -n $bound_g && -n $bound_udc ]] || continue
    [[ $bound_g == "$USB_CFG/"* && $bound_g != "$g_path" && $bound_g =~ ^(/[A-Za-z0-9._-]+)+$ && $bound_udc =~ ^[A-Za-z0-9_.-]+$ ]] || \
      die "$E_ENV" "Android returned an unexpected active USB gadget binding; refusing to replace it."
    [[ ${bound_g##*/} =~ ^[A-Za-z0-9_.-]+$ ]] || die "$E_ENV" "Android returned an unsafe USB gadget name."
    undo+="if [ -f '$bound_g/UDC' ]; then cur=\$(cat '$bound_g/UDC' 2>/dev/null); if [ -z \"\$cur\" ]; then echo '$bound_udc' > '$bound_g/UDC'; fi; [ \"\$(cat '$bound_g/UDC' 2>/dev/null)\" = '$bound_udc' ]; else exit 1; fi; "
  done <<<"$bindings"
  undo+="[ ! -e '$g_path' ]; exit 0"
  JID_USB_NET=$(journal_push "$undo")
  info "Switching USB to the dedicated RNDIS network gadget. ADB and the phone's current USB function will pause until serving stops."

  # Record the undo first; never remove an Android-owned gadget directory.
  mkdir -p "$RUN"
  run_root "setprop sys.usb.config none 2>/dev/null; sleep 1; [ \"\$(getprop sys.usb.config 2>/dev/null)\" = none ]" >/dev/null 2>&1 || \
    die "$E_ENV" "Android did not release its current USB gadget configuration. No existing gadget was removed."
  run_root "set -e
    G='$g_path'
    mkdir -p \"\$G/strings/0x409\" \"\$G/configs/c.1/strings/0x409\" \"\$G/functions/rndis.usb0\"
    echo '0x$vid' > \"\$G/idVendor\"
    echo '0x$pid' > \"\$G/idProduct\"
    echo '0x0100' > \"\$G/bcdDevice\"
    echo '0x0200' > \"\$G/bcdUSB\"
    echo 'netboot-android' > \"\$G/strings/0x409/manufacturer\"
    echo 'USB netboot RNDIS' > \"\$G/strings/0x409/product\"
    echo 'netboot-$$' > \"\$G/strings/0x409/serialnumber\"
    echo '0x80' > \"\$G/configs/c.1/bmAttributes\"
    echo '250' > \"\$G/configs/c.1/MaxPower\"
    echo '$USB_NET_DEV_MAC' > \"\$G/functions/rndis.usb0/dev_addr\"
    echo '$USB_NET_HOST_MAC' > \"\$G/functions/rndis.usb0/host_addr\"
    ln -s \"\$G/functions/rndis.usb0\" \"\$G/configs/c.1/rndis.usb0\"
    U=\$(ls -1 '$USB_UDC_DIR' 2>/dev/null | head -n1)
    [ -n \"\$U\" ]
    echo \"\$U\" > \"\$G/UDC\"
  " >/dev/null 2>"$RUN/usb-net.err" || {
    local why
    why=$(tr '\n' ' ' < "$RUN/usb-net.err" 2>/dev/null | cut -c1-240)
    die "$E_ENV" "Could not initialize the RNDIS gadget (${why:-kernel/configfs refused it}). Its recorded cleanup will restore the prior USB mode."
  }

  local tries=0
  until ip_q -o link show dev "$IFACE" >/dev/null 2>&1; do
    (( ++tries < 20 )) || die "$E_ENV" "The RNDIS gadget bound, but interface $IFACE did not appear. Set USB_NET_IFACE to the interface name this kernel creates."
    sleep 0.5
  done
  DIRECT_CIDR=$USB_NET_CIDR
  ok "USB RNDIS interface is ready: $IFACE ($USB_NET_CIDR)"
}

cleanup() {
  local rc=$? recovery_ok=1
  trap - EXIT
  trap - INT TERM HUP
  set +e
  kill_servers
  journal_replay || recovery_ok=0
  (( IS_TERMUX )) && termux-wake-unlock 2>/dev/null || true
  run_root "chown -R $(id -u):$(id -g) '$RUN'" >/dev/null 2>&1 || true
  if [[ -n $TAIL_PID ]]; then kill "$TAIL_PID" 2>/dev/null || true; fi
  if [[ -n $DEEP_PID ]]; then pkill -P "$DEEP_PID" 2>/dev/null || true; kill "$DEEP_PID" 2>/dev/null || true; fi
  if (( recovery_ok )) && [[ $(journal_count) == 0 ]]; then
    note_serve "stopped"
  else
    note_serve "recovery-pending ($(journal_count) journal record(s)); run $0 heal"
    warn "Some host state could not be restored. Recovery records were retained; run '$0 heal' or '$0 usb-netboot stop'."
  fi
  release_lock
  echo
  info "Servers stopped"
  exit "$rc"
}

serve() {
  if (( IS_PROOT )); then
    die "$E_ENV" "You are inside a proot Linux environment. It cannot see the phone's network or open the DHCP/TFTP ports, so it cannot serve a PC. Type 'exit' to return to Termux and run this there (rooted). This environment is good for building the loader: $0 proot-build"
  fi
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  note_serve "starting ($DISTRO/$TARGET_ARCH; mode=$DHCP_MODE)"
  journal_replay || die "$E_ENV" "A previous run has unfinished host cleanup. Run '$0 heal' before starting again."
  [[ $DHCP_MODE != usb ]] || initialize_usb_netboot_bridge
  resolve_network
  require_ready
  [[ $MODE == direct ]] && setup_direct
  resolve_network

  grep -q "^interface=$IFACE$" "$DNSMASQ_CONF" && grep -q "$PHONE_IP:$HTTP_PORT" "$TFTP/boot.ipxe" \
    || die "Network changed since configure (now $IFACE $PHONE_IP). Run: $0 configure"

  auto_backup serve
  verify_manifest
  save_profile

  if port_in_use tcp "$HTTP_PORT"; then die "$E_BUSY" "TCP $HTTP_PORT is in use. Set HTTP_PORT=... or run: $0 clean"; fi
  if port_in_use udp 67; then warn "UDP 67 is in use. dnsmasq may fail to bind (see selinux or hotspot notes)."; fi
  if port_in_use udp 69; then warn "UDP 69 is in use. TFTP may fail to bind."; fi

  (( IS_TERMUX )) && { termux-wake-lock 2>/dev/null || true; }
  [[ $IFACE == wlan* || $IFACE == wl* ]] && power_save_off

  mkdir -p "$RUN"
  DNS_LOG="$ROOT/dnsmasq.log"
  printf '\n--- server start %s ---\n' "$(now_iso)" >> "$HTTP_LOG"
  info "Starting the HTTP server on $PHONE_IP:$HTTP_PORT (log: $HTTP_LOG)"
  start_http || die "$E_ENV" "HTTP server failed to start. See $HTTP_LOG.err"

  local vb_text="ON (signed, client verifies)" mode_label=$MODE
  [[ $DHCP_MODE == usb ]] && mode_label="USB RNDIS direct"
  [[ $VERIFIED_BOOT == 1 ]] || vb_text="OFF"
  [[ $BOOT_LOADER == shim ]] && vb_text="Ubuntu signed chain (Secure Boot ok)"
  echo
  box \
    "PXE SERVER STATUS: RUNNING" \
    "" \
    "Live system    : $P_LABEL / $TARGET_ARCH" \
    "Client RAM     : about $CLIENT_RAM_GB GB or more" \
    "Interface      : $IFACE ($mode_label DHCP)" \
    "Subnet         : $NET/$PREFIX_LEN" \
    "Server IP      : $PHONE_IP" \
    "Client URL     : $BASE_URL" \
    "Verified boot  : $vb_text" \
    "" \
    "Watching itself: restarts a crashed server, follows an address change" \
    "Live HTTP log  : $0 logs" \
    "Press Ctrl+C to stop."
  echo

  rm -f "$RUN/DEEP_FAIL" "$RUN/DEEP_OK"
  if (( ${#BIG_FAST[@]} )); then
    info "Verifying ${#BIG_FAST[@]} big file(s) in the background at low priority; serving starts now"
    deep_verify_bg & DEEP_PID=$!
  fi

  info "Starting dnsmasq ($MODE DHCP + TFTP) as root"
  start_dns
  tail -n 0 -F "$DNS_LOG" 2>/dev/null & TAIL_PID=$!
  wait_dns_up || die "$E_ENV" "dnsmasq exited right after starting. Its last words: $(tail -n 3 "$DNS_LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-300). If it could not bind a port, check: $0 selinux status, and whether a hotspot or another DHCP/TFTP service holds ports 67/69."
  protect_pid "$(run_root "cat '$RUN/dnsmasq.pid'" 2>/dev/null || true)"
  note_serve "started ($DISTRO/$TARGET_ARCH on $IFACE $PHONE_IP; mode=$DHCP_MODE)"
  ok "Ready. Boot the PC from the network now."
  pc_instructions
  watchdog || true
  serve_epilogue
}

http_only_cleanup() {
  local rc=$?
  trap - EXIT INT TERM HUP
  set +e
  if [[ -n ${SERVE_HTTP_PID:-} ]]; then
    kill "$SERVE_HTTP_PID" 2>/dev/null
    wait "$SERVE_HTTP_PID" 2>/dev/null
  fi
  (( IS_TERMUX )) && termux-wake-unlock 2>/dev/null || true
  note_serve "${HTTP_ONLY_STATUS:-failed} (HTTP-only)"
  release_lock
  exit "$rc"
}

serve_http_only() {
  (( ! IS_PROOT )) || die "$E_ENV" "Start HTTP-only serving from Termux or Linux, not from proot."
  [[ $DISTRO == windows || $DISTRO == win11 ]] && [[ $TARGET_ARCH == x86_64 ]] \
    || die "$E_USAGE" "HTTP Boot mode currently supports Windows Setup on x86_64 UEFI PCs only."
  [[ $BOOT_LOADER == ipxe ]] || die "$E_USAGE" "HTTP Boot mode requires the iPXE loader (BOOT_LOADER=ipxe)."
  [[ $VERIFIED_BOOT == 1 ]] || die "$E_USAGE" "HTTP Boot requires VERIFIED_BOOT=1 so iPXE can authenticate the second stage and boot files."
  [[ $DHCP_MODE == proxy || $DHCP_MODE == auto ]] \
    || die "$E_USAGE" "HTTP-only mode does not provide DHCP. Use --mode proxy on the existing LAN."
  [[ $HTTP_PORT =~ ^[0-9]{1,5}$ ]] && (( 10#$HTTP_PORT >= 1 && 10#$HTTP_PORT <= 65535 )) \
    || die "$E_USAGE" "HTTP_PORT must be an integer from 1 through 65535."

  trap http_only_cleanup EXIT
  local HTTP_ONLY_STATUS=failed
  trap 'HTTP_ONLY_STATUS=stopped; exit 129' HUP
  trap 'HTTP_ONLY_STATUS=stopped; exit 130' INT
  trap 'HTTP_ONLY_STATUS=stopped; exit 143' TERM
  note_serve "starting (Windows HTTP-only; mode=proxy)"
  resolve_network
  [[ $MODE == proxy ]] || die "$E_USAGE" "HTTP-only mode requires an existing LAN DHCP server; it never starts DHCP or TFTP."
  require_http_ready
  [[ -s $HTTP/ipxe.efi && -s $HTTP/boot.ipxe ]] \
    || die "$E_INTEGRITY" "HTTP Boot files are missing. Re-run configure with the Windows ISO and iPXE loader ready."
  [[ $VERIFIED_BOOT != 1 || -s $HTTP/boot.ipxe.sig ]] \
    || die "$E_INTEGRITY" "Signed HTTP Boot script is missing."
  [[ -s $IPXE_BUILT ]] && grep -Fqx "fallback_server=$PHONE_IP" "$IPXE_BUILT" \
    || die "$E_INTEGRITY" "The iPXE loader is not built with this server address. Rebuild with FALLBACK_SERVER=$PHONE_IP $0 build-ipxe."
  grep -Fqx "http_port=$HTTP_PORT" "$IPXE_BUILT" \
    || die "$E_INTEGRITY" "The iPXE loader was built for a different HTTP port. Rebuild it with HTTP_PORT=$HTTP_PORT."
  grep -q "$PHONE_IP:$HTTP_PORT" "$TFTP/boot.ipxe" \
    || die "$E_INTEGRITY" "The boot script has a stale server address. Re-run configure on this LAN."
  verify_manifest
  if port_in_use tcp "$HTTP_PORT"; then
    die "$E_BUSY" "TCP $HTTP_PORT is in use. Set HTTP_PORT=... and re-run configure."
  fi

  if (( IS_TERMUX )); then
    termux-wake-lock 2>/dev/null || warn "Install Termux:API and allow it to keep this device awake, or keep Termux foregrounded."
  fi
  start_http || die "$E_ENV" "HTTP server failed to start. See $HTTP_LOG.err"
  HTTP_ONLY_STATUS=running
  note_serve "started (Windows HTTP-only on $IFACE $PHONE_IP:$HTTP_PORT)"
  echo
  box \
    "WINDOWS HTTP BOOT SERVER: RUNNING" \
    "" \
    "Server URL     : http://$PHONE_IP:$HTTP_PORT" \
    "UEFI boot URI  : http://$PHONE_IP:$HTTP_PORT/ipxe.efi" \
    "Network        : existing LAN DHCP; no DHCP/TFTP started" \
    "Integrity      : verified manifest and signed iPXE boot script" \
    "" \
    "Configure the router or UEFI firmware to fetch the URI above." \
    "Only use this on a private LAN; served boot files are unauthenticated."
  echo
  local unhealthy=0
  while kill -0 "$SERVE_HTTP_PID" 2>/dev/null; do
    if http_health; then
      unhealthy=0
    else
      unhealthy=$((unhealthy + 1))
      if (( unhealthy >= 3 )); then
        HTTP_ONLY_STATUS=failed
        kill "$SERVE_HTTP_PID" 2>/dev/null || true
        wait "$SERVE_HTTP_PID" 2>/dev/null || true
        die "$E_ENV" "HTTP health check failed three times; stopping instead of reporting a working boot service."
      fi
    fi
    sleep 2
  done
  local rc=0
  wait "$SERVE_HTTP_PID" || rc=$?
  HTTP_ONLY_STATUS=failed
  die "$E_ENV" "HTTP server stopped unexpectedly (exit $rc); boot service is not running."
}

# ---- server processes, supervised by watchdog() ------------------------------------
start_http() {
  local iso_pin=""
  if [[ $DISTRO == windows || $DISTRO == win11 ]]; then iso_pin=$ISO_SHA256; fi
  HTTPD_LOG="$HTTP_LOG" HTTPD_ALLOW="$ISO" HTTPD_MANIFEST="$MANIFEST" HTTPD_ISO_PATH="$ISO" HTTPD_ISO_SHA256="$iso_pin" \
    "$PYTHON" "$LIB/httpd.py" "$PHONE_IP" "$HTTP_PORT" "$HTTP" >> "$HTTP_LOG.err" 2>&1 &
  SERVE_HTTP_PID=$!
  local i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    sleep 0.3
    kill -0 "$SERVE_HTTP_PID" 2>/dev/null || return 1
    http_health && { protect_pid "$SERVE_HTTP_PID"; return 0; }
  done
  kill -0 "$SERVE_HTTP_PID" 2>/dev/null
}

http_health() { curl -fsS -m 2 -o /dev/null "http://$PHONE_IP:$HTTP_PORT/healthz" 2>/dev/null; }
http_stats()  { curl -fsS -m 2 "http://$PHONE_IP:$HTTP_PORT/healthz" 2>/dev/null || true; }

DNS_JOB=""
trusted_dnsmasq_binary() {
  local bin=${DNSMASQ:-} real owner perm mode
  [[ -n $bin ]] || return 1
  [[ $bin == /* ]] || bin=$(command -v -- "$bin" 2>/dev/null || true)
  [[ $bin == /* && -f $bin && -x $bin ]] || return 1
  real=$(readlink -f "$bin" 2>/dev/null) || return 1
  [[ $real != *"'"* && ! $real =~ [[:cntrl:]] ]] || return 1
  owner=$(stat -c %u "$real" 2>/dev/null) || return 1
  perm=$(stat -c %a "$real" 2>/dev/null) || return 1
  [[ $perm =~ ^[0-7]{3,4}$ ]] || return 1
  mode=$((8#$perm))
  (( mode & 0022 )) && return 1
  if (( IS_TERMUX )); then
    [[ $real == "$PREFIX/"* || $owner == 0 ]] || return 1
  else
    [[ $owner == 0 ]] || return 1
  fi
  printf '%s' "$real"
}

start_dns() {
  local ldp="" bin bin_q conf_q lib_q
  bin=$(trusted_dnsmasq_binary) || die "$E_INTEGRITY" "Refusing to run dnsmasq as root: its path, owner, or permissions are unsafe. Install it through the host package manager."
  printf -v bin_q '%q' "$bin"
  printf -v conf_q '%q' "$DNSMASQ_CONF"
  if (( IS_TERMUX )); then
    printf -v lib_q '%q' "$PREFIX/lib"
    ldp="LD_LIBRARY_PATH=$lib_q "
  fi
  run_root "rm -f '$RUN/dnsmasq.pid'" >/dev/null 2>&1 || true     # a leftover file must not vouch for a dead dnsmasq
  { run_root "${ldp}${bin_q} --no-daemon --conf-file=${conf_q}" || true; } >> "$DNS_LOG" 2>&1 &
  DNS_JOB=$!
}

# dnsmasq runs in the foreground under that job, so the job being alive means dnsmasq is alive.
# (The PID file is only a fallback: on some phones it appears late or cannot be read.)
dns_alive() {
  if [[ -n $DNS_JOB ]] && kill -0 "$DNS_JOB" 2>/dev/null; then return 0; fi
  run_root "p=\$(cat '$RUN/dnsmasq.pid' 2>/dev/null); [ -n \"\$p\" ] && kill -0 \"\$p\" 2>/dev/null" >/dev/null 2>&1
}

# dnsmasq that cannot bind a port exits within a fraction of a second; give it a few seconds of proof
wait_dns_up() {
  local i
  for i in 1 2 3 4 5 6 7 8; do
    sleep 0.5
    dns_alive || return 1
  done
  return 0
}

stop_dns() {
  run_root "kill \$(cat '$RUN/dnsmasq.pid' 2>/dev/null) 2>/dev/null; rm -f '$RUN/dnsmasq.pid'; pkill -f '$DNSMASQ_CONF' 2>/dev/null; true" >/dev/null 2>&1 || true
}

# Android's low-memory killer kills the least important apps first; make ours important.
protect_pid() {
  (( IS_ANDROID )) || return 0
  [[ ${1:-} =~ ^[0-9]+$ ]] || return 0
  run_root "echo -500 > /proc/$1/oom_score_adj" >/dev/null 2>&1 || true
}

WD_TIMES=()
wd_budget() {   # at most 5 restarts per 5 minutes; backs off a little each time
  local now t keep=()
  now=$(date +%s)
  for t in "${WD_TIMES[@]}"; do (( now - t < 300 )) && keep+=("$t"); done
  WD_TIMES=("${keep[@]}")
  (( ${#WD_TIMES[@]} < 5 )) || return 1
  sleep $(( ${#WD_TIMES[@]} * 2 ))
  WD_TIMES+=("$now")
  return 0
}

wd_restart() {   # http | dns
  if [[ -f $RUN/DEEP_FAIL ]]; then return 0; fi
  if ! wd_budget; then
    err "The $1 server keeps crashing (5 restarts in 5 minutes). Stopping so you can look. Log: $LOG_FILE"
    log_event ERROR "watchdog gave up on $1"
    return 1
  fi
  case "$1" in
    http) kill "$SERVE_HTTP_PID" 2>/dev/null || true
          if start_http; then ok "HTTP server restarted"; log_event WARN "watchdog restarted http"; else warn "HTTP restart failed; will retry"; fi ;;
    dns)  stop_dns; start_dns
          if wait_dns_up; then ok "dnsmasq restarted"; log_event WARN "watchdog restarted dnsmasq"; protect_pid "$(run_root "cat '$RUN/dnsmasq.pid'" 2>/dev/null || true)"; else warn "dnsmasq restart failed; will retry"; fi ;;
  esac
  return 0
}

NET_LOST=0
net_check() {
  local cur
  cur=$( ( LOG_QUIET=1; resolve_network >/dev/null 2>&1 && printf '%s %s' "$IFACE" "$PHONE_IP" ) 2>/dev/null || true )
  if [[ -z $cur ]]; then
    (( NET_LOST )) || warn "Network lost on $IFACE. The servers stay up and will carry on when it returns."
    NET_LOST=1; return 0
  fi
  NET_LOST=0
  [[ ${cur#* } != "$PHONE_IP" ]] || return 0
  warn "Phone address changed ($PHONE_IP -> ${cur#* }). Re-signing boot files and restarting the servers."
  log_event WARN "address change $PHONE_IP -> ${cur#* }"
  resolve_network
  if ( configure ) >/dev/null 2>&1; then
    kill "$SERVE_HTTP_PID" 2>/dev/null || true; stop_dns
    start_http && start_dns
    sleep 1
    if dns_alive; then ok "Serving again on $PHONE_IP"; else warn "Servers did not come back; the watchdog will retry."; fi
  else
    err "Could not update the boot files for the new address. Run: $0 heal"
  fi
}

LAST_REQ=-1
show_activity() {
  local st req bytes
  st=$(http_stats)
  [[ $st =~ requests=([0-9]+)\ bytes=([0-9]+) ]] || return 0
  req=${BASH_REMATCH[1]}; bytes=${BASH_REMATCH[2]}
  if [[ $req != "$LAST_REQ" ]]; then
    LAST_REQ=$req
    printf '%s[%s]%s %s requests served, %s MB sent\n' "$C_DIM" "$(date +%H:%M:%S)" "$C_RESET" "$req" "$((bytes/1048576))"
  fi
  if [[ -f $DNS_LOG ]] && (( $(file_size "$DNS_LOG") > 5242880 )); then : > "$DNS_LOG"; fi
}

watchdog() {
  local tick=0 bad=0
  while :; do
    sleep 2 & wait $! || true
    tick=$((tick+2))
    if [[ -f $RUN/DEEP_FAIL ]]; then return 0; fi
    if ! kill -0 "$SERVE_HTTP_PID" 2>/dev/null; then
      warn "HTTP server stopped unexpectedly"; wd_restart http || return 1
    elif (( tick % 6 == 0 )); then
      if http_health; then bad=0
      else
        bad=$((bad+1))
        if (( bad >= 3 )); then warn "HTTP server is not answering"; bad=0; wd_restart http || return 1; fi
      fi
    fi
    if (( tick % 4 == 0 )) && ! dns_alive && [[ ! -f $RUN/DEEP_FAIL ]]; then
      warn "dnsmasq stopped unexpectedly"; wd_restart dns || return 1
    fi
    if (( tick % 6 == 0 )); then net_check; fi
    if (( tick % 10 == 0 )); then show_activity; fi
  done
}

serve_epilogue() {
  if [[ -f $RUN/DEEP_FAIL ]]; then
    die "$E_INTEGRITY" "Served file changed on disk: $(cat "$RUN/DEEP_FAIL"). Servers were stopped. Run '$0 heal' and re-extract."
  fi
}

logs() {
  [[ -f $HTTP_LOG ]] || die "No log yet. Start the server first: $0 serve"
  info "Following $HTTP_LOG (Ctrl+C to stop)"
  tail -n 50 -f "$HTTP_LOG"
}

selinux_ctl() {
  (( IS_ANDROID )) || { info "SELinux control is for Android only"; return 0; }
  case "${1:-status}" in
    status)     run_root getenforce ;;
    permissive) warn "This lowers device security. Restore with: $0 selinux enforcing"
                run_root "setenforce 0" && ok "SELinux set to permissive" ;;
    enforcing)  run_root "setenforce 1" && ok "SELinux set to enforcing" ;;
    *) die "Usage: $0 selinux {status|permissive|enforcing}" ;;
  esac
}

# =============================================================================
# Diagnostics
# =============================================================================
check() {
  local fails=0 t avail_mb cidr link_state http_only=0
  rootless_windows_http_available && http_only=1

  info "Pre-flight checks: $DISTRO / $TARGET_ARCH on $(uname -m) ($( ((IS_TERMUX)) && echo Termux || echo Linux ))"

  if root_access_available || { (( ! IS_ANDROID )) && sudo -n true 2>/dev/null; }; then
    ok "Root available"
  elif (( http_only )); then
    warn "Root unavailable: classic DHCP/TFTP PXE is unavailable; Windows HTTP Boot can run without root."
  else
    if (( IS_ANDROID )); then
      err "No root. Grant Termux root in Magisk or KernelSU."; fails=$((fails+1))
    else
      warn "Root will be requested through sudo when needed"
    fi
  fi

  if [[ -n $DNSMASQ && -x $DNSMASQ ]]; then ok "dnsmasq: $DNSMASQ"
  elif (( http_only )); then warn "dnsmasq missing: HTTP Boot does not use DHCP or TFTP."
  else err "dnsmasq missing (run: $0 deps)"; fails=$((fails+1)); fi
  if [[ -n $PYTHON ]]; then ok "python: $PYTHON"; else err "python3 missing (run: $0 deps)"; fails=$((fails+1)); fi

  for t in bsdtar curl ip awk gpg openssl sha256sum sha512sum; do
    if command -v "$t" >/dev/null 2>&1; then ok "Tool present: $t"; else err "Tool missing: $t (run: $0 deps)"; fails=$((fails+1)); fi
  done
  for t in git make perl; do
    if command -v "$t" >/dev/null 2>&1; then ok "Build tool present: $t"; else warn "Build tool missing: $t (needed for build-ipxe)"; fi
  done

  if (( ! http_only )); then
    if port_in_use udp 67; then warn "UDP 67 (DHCP) in use"; else ok "UDP 67 free"; fi
    if port_in_use udp 69; then warn "UDP 69 (TFTP) in use"; else ok "UDP 69 free"; fi
    if port_in_use udp 4011; then warn "UDP 4011 (PXE) in use"; else ok "UDP 4011 free"; fi
  fi
  if port_in_use tcp "$HTTP_PORT"; then warn "TCP $HTTP_PORT in use"; else ok "TCP $HTTP_PORT free"; fi

  mkdir -p "$ROOT"
  avail_mb=$(free_mb "$ROOT")
  if (( avail_mb >= MIN_FREE_MB )); then
    ok "Storage: $avail_mb MB free (need $MIN_FREE_MB MB for $DISTRO)"
  else
    err "Storage: only $avail_mb MB free (need $MIN_FREE_MB MB for $DISTRO)"; fails=$((fails+1))
  fi

  case "$(fs_type "$ROOT")" in
    msdos|vfat|exfat) err "Folder is on a FAT/exFAT drive: no files over 4 GB and no links. Use internal storage."; fails=$((fails+1)) ;;
    fuse*|sdcardfs)   warn "Folder is on slow shared storage ($(fs_type "$ROOT")). Internal storage is faster." ;;
  esac
  local ma; ma=$(mem_avail_mb)
  if (( ma > 0 && ma < 300 )); then warn "Only $ma MB of RAM free. Close other apps so Android keeps the servers alive."; fi

  if [[ $DHCP_MODE == usb ]]; then
    if (( IS_ANDROID )); then
      ok "USB RNDIS link will be created when serving starts: $USB_NET_IFACE $USB_NET_CIDR"
      info "The Android gadget controller, this device's VID/PID, and RNDIS kernel support are checked at startup."
      warn "The PC's firmware must support USB RNDIS network boot; many UEFI systems only PXE-boot supported Ethernet adapters."
    else
      err "USB gadget network mode is Android-only."; fails=$((fails+1))
    fi
  elif ( resolve_network ) >/dev/null 2>&1; then
    resolve_network
    link_state=$(ip_q -o link show "$IFACE")
    ok "Network: $IFACE $PHONE_IP/$PREFIX_LEN, mode $MODE${link_state:+, link up}"
    (( IS_HOTSPOT )) && warn "$IFACE looks like a hotspot. Android's DHCP server may block port 67."
    if [[ $MODE == proxy ]]; then
      info "Proxy mode needs the PC on the same network segment as $IFACE. Guest Wi-Fi and AP client isolation block PXE."
    fi
  elif (( IS_PROOT )); then
    warn "Inside a proot Linux: the phone's network and ports 67/69 are not reachable from here. Use this environment to BUILD the loader (run: $0 proot-build). Serve from Termux itself."
  else
    err "No usable network interface (set IFACE=..., or choose --mode direct/usb for a cable)"; fails=$((fails+1))
  fi

  if (( ! IS_ANDROID )); then
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
      warn "ufw is active. Allow UDP 67, 69, 4011 and TCP $HTTP_PORT."
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
      warn "firewalld is active. Allow UDP 67, 69, 4011 and TCP $HTTP_PORT."
    fi
  else
    info "SELinux: $(run_root getenforce 2>/dev/null || echo unknown)"
  fi

  if [[ -n $(attest_fpr) ]]; then ok "Attestation key: $(attest_fpr)"; else warn "No attestation identity (run: $0 attest-init)"; fi
  if [[ -s $ATTEST/script.sha256.asc ]]; then ok "Script self-signature present"; else warn "Script not self-signed (run: $0 self-sign)"; fi

  local expired=0 h
  for h in $(pin_hosts_for_target); do
    if [[ -z $(active_pins "$h") ]]; then warn "No valid pin for $h"; expired=$((expired+1)); fi
  done
  (( expired == 0 )) && ok "Valid pins for all hosts in use"
  [[ -s $PIN_AUDIT ]] && grep -q INTERCEPTION "$PIN_AUDIT" && warn "Pin audit log contains INTERCEPTION entries: $PIN_AUDIT"

  if [[ $BOOT_LOADER == shim ]]; then
    if shim_ready; then ok "Ubuntu's signed boot files (shim + grub) present"; else warn "Ubuntu's signed boot files not fetched yet (run: $0 shim-fetch)"; fi
  elif [[ -s $IPXE_BUILT ]]; then ok "iPXE: $(head -n1 "$IPXE_BUILT")"; else warn "iPXE not built or imported yet"; fi
  if iso_is_verified; then ok "ISO present and verified"; elif [[ -s $ISO ]]; then warn "ISO present but not verified"; else warn "ISO not downloaded"; fi
  if [[ -f $LAYOUT ]]; then ok "Boot files extracted"; else warn "Not extracted yet"; fi
  if [[ -f $MANIFEST ]]; then ok "Configured (manifest present)"; else warn "Not configured yet"; fi
  if [[ $BOOT_LOADER == shim ]]; then
    info "Client needs about $CLIENT_RAM_GB GB RAM and network (PXE) boot enabled. Leave Secure Boot as it is."
  else
    info "Client needs about $CLIENT_RAM_GB GB RAM and network (PXE) boot enabled. This loader is not Secure Boot signed: only Ubuntu has a signed route."
  fi

  echo
  if (( fails == 0 )); then ok "All required checks passed"; else err "$fails required check(s) failed"; return 1; fi
}

clean() {
  auto_backup clean
  info "Stopping servers"
  kill_servers
  ok "Servers stopped"

  if [[ -d $HTTP ]]; then
    run_root "chown -R $(id -u):$(id -g) '$HTTP' '$RUN'" >/dev/null 2>&1 || true
    rm -rf -- "${HTTP:?}"/*
    ok "Extracted and served files removed"
  fi
  rm -f -- "$TFTP/boot.ipxe" "$TFTP/boot.ipxe.sig" "$TFTP/undionly.0" "$DNSMASQ_CONF" "$HTTP_LOG"
  [[ ! -e $TFTP_SERVE ]] || chmod -R u+w "$TFTP_SERVE"
  rm -rf -- "${TFTP_SERVE:?}"
  rm -f -- "$STATE"/*.layout "$STATE"/*.manifest "$STATE"/*.config
  rm -rf -- "${RUN:?}"
  ok "Generated configs and manifests removed"
  info "Kept: ISOs and their verification records, iPXE binaries and source, pins, keyrings, attestation identity and reports"
}

# =============================================================================
# Health: status, doctor, heal, go
# =============================================================================
fs_type()  { stat -f -c %T "$1" 2>/dev/null || echo unknown; }
mem_avail_mb() { awk '/MemAvailable/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0; }
is_pid_alive() { [[ -n ${1:-} ]] && kill -0 "$1" 2>/dev/null; }

PROFILE="$STATE/profile"
PROFILE_IFACE_LOADED=0
save_profile() {
  mkdir -p "$STATE"
  local v
  for v in "$DISTRO" "$TARGET_ARCH" "$DHCP_MODE" "$HTTP_PORT" "$USB_NET_IFACE" "$USB_NET_CIDR" "$BOOT_LOADER"; do
    [[ $v != *"'"* && $v != *$'\n'* && $v != *$'\r'* ]] || { warn "Settings contain an unsafe character; profile was not updated."; return 1; }
  done
  [[ ${IFACE:-} != *"'"* && ${IFACE:-} != *$'\n'* && ${IFACE:-} != *$'\r'* ]] || { warn "Interface name contains an unsafe character; profile was not updated."; return 1; }
  {
    printf "DISTRO='%s'\n" "$DISTRO"
    printf "TARGET_ARCH='%s'\n" "$TARGET_ARCH"
    printf "DHCP_MODE='%s'\n" "$DHCP_MODE"
    if [[ $DHCP_MODE != usb && ( " $CLI_SET " == *" IFACE "* || -n ${PRE_ENV[IFACE]:-} || $PROFILE_IFACE_LOADED == 1 ) ]]; then printf "IFACE='%s'\n" "${IFACE:-}"; fi
    printf "HTTP_PORT='%s'\n" "$HTTP_PORT"
    printf "USB_NET_IFACE='%s'\n" "$USB_NET_IFACE"
    printf "USB_NET_CIDR='%s'\n" "$USB_NET_CIDR"
    [[ $BOOT_LOADER_AUTO == 1 ]] || printf "BOOT_LOADER_PICK='%s'\n" "$BOOT_LOADER"
  } | atomic_write "$PROFILE"
}
load_profile() {   # applies only values you did not give on the command line / environment
  [[ -r $PROFILE ]] || return 1
  local line name val
  while IFS= read -r line; do
    name=${line%%=*}; val=${line#*=}
    [[ $val == \'*\' ]] || continue
    val=${val:1:${#val}-2}
    [[ $val != *\'* && -n $val ]] || continue
    case "$name" in
      DISTRO|TARGET_ARCH|DHCP_MODE|IFACE|HTTP_PORT|USB_NET_IFACE|USB_NET_CIDR)
        [[ $val != *$'\n'* && $val != *$'\r'* && $val != *\'* ]] || continue
        case "$name" in
          USB_NET_IFACE) [[ $val =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || continue ;;
          USB_NET_CIDR) [[ $val =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}/(0|[1-9][0-9]?)$ ]] || continue ;;
          HTTP_PORT) [[ $val =~ ^[0-9]{1,5}$ ]] && (( 10#$val >= 1 && 10#$val <= 65535 )) || continue ;;
          IFACE) [[ $DHCP_MODE != usb && $val =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || continue ;;
          DHCP_MODE) [[ $val == auto || $val == proxy || $val == direct || $val == usb ]] || continue ;;
        esac
        if [[ " $CLI_SET " != *" $name "* && -z ${PRE_ENV[$name]:-} ]]; then
          printf -v "$name" '%s' "$val"
          [[ $name != IFACE ]] || PROFILE_IFACE_LOADED=1
        fi ;;
      BOOT_LOADER_PICK)   # only a choice you made yourself is remembered; older profiles stored a default here
        [[ $val == shim || $val == ipxe ]] || continue
        [[ " $CLI_SET " == *" BOOT_LOADER "* || -n ${PRE_ENV[BOOT_LOADER]:-} ]] && continue
        BOOT_LOADER=$val; BOOT_LOADER_AUTO=0 ;;
    esac
  done < "$PROFILE"
  return 0
}
note_serve() { printf '%s %s\n' "$(now_iso)" "$1" | atomic_write "$STATE/last-serve" 2>/dev/null || true; }

F_LVL=(); F_TAG=(); F_MSG=(); F_FIX=()
finding() { F_LVL+=("$1"); F_TAG+=("$2"); F_MSG+=("$3"); F_FIX+=("${4:-}"); }

orphans_running() {
  command -v pgrep >/dev/null 2>&1 || return 1
  pgrep -f "$LIB/httpd.py" >/dev/null 2>&1 || pgrep -f "$DNSMASQ_CONF" >/dev/null 2>&1
}

diagnose() {
  F_LVL=(); F_TAG=(); F_MSG=(); F_FIX=()
  local other=0 cfg_ip cur n avail ft ma last age st f missing
  # lock
  if [[ -f $LOCK_DIR/owner ]] && lock_owner_alive; then
    read -r n _ < "$LOCK_DIR/owner"
    if [[ $n != "$BASHPID" ]]; then other=1; finding INFO LOCK "Another netboot-android command is running (pid $n)" ""; fi
  fi
  # leftovers from a crash
  n=$(journal_count)
  (( n == 0 )) || finding WARN JOURNAL "$n system change(s) from an earlier run were never undone (IP address, rules, Wi-Fi mode)" "$0 heal"
  if (( ! other )) && orphans_running; then finding WARN ORPHAN "Server processes from an earlier run are still running" "$0 heal"; fi
  if [[ -d $HTTP.new ]] || compgen -G "$HTTP.old.*" >/dev/null || compgen -G "$STATE/*.tmp" >/dev/null || compgen -G "$STATE/.conf.*" >/dev/null; then
    finding WARN TMPFILES "Half-finished temporary files from an interrupted step" "$0 heal"
  fi
  if compgen -G "$ROOT/*.part" >/dev/null; then
    finding INFO PARTIAL "A partial download is saved and will resume (run: $0 fetch)" ""
  fi
  if [[ -d $RUN && ! -O $RUN && $(id -u) -ne 0 ]]; then finding WARN PERMS "$RUN is owned by root from the last serve" "$0 heal"; fi
  if [[ -f $DNSMASQ_CONF && ! -f $LIB/httpd.py ]]; then finding WARN LIBS "Helper programs are missing" "$0 heal"; fi
  # storage and memory
  mkdir -p "$ROOT" 2>/dev/null || true
  avail=$(free_mb "$ROOT")
  if (( avail >= ${MIN_FREE_MB:-0} )); then finding OK DISK "Storage: $avail MB free" ""
  elif [[ -f $MANIFEST ]]; then finding WARN DISK "Storage is low: $avail MB free (serving still works)" "$0 clean   (keeps ISOs and keys)"
  else finding FAIL DISK "Storage: only $avail MB free, need ${MIN_FREE_MB:-?} MB for $DISTRO" "free space or set NETBOOT_HOME to a bigger drive"; fi
  ft=$(fs_type "$ROOT")
  case "$ft" in
    msdos|vfat|exfat) finding FAIL FSTYPE "Folder is on a $ft drive: no files over 4 GB, no links. Move NETBOOT_HOME to internal storage" "NETBOOT_HOME=\$HOME/netboot" ;;
    fuse*|sdcardfs)   finding WARN FSTYPE "Folder is on $ft storage (slow, may lack links). Internal storage is faster and safer" "" ;;
  esac
  ma=$(mem_avail_mb)
  if (( ma > 0 && ma < 300 )); then finding WARN MEM "Only $ma MB of RAM free: close other apps so Android keeps the servers alive" ""
  elif (( ma > 0 )); then finding OK MEM "Memory: $ma MB free"; fi
  # required programs (installed by the "deps" step)
  missing=$(missing_tools)
  if [[ -n $missing ]]; then finding FAIL TOOLS "Missing programs: $missing. Setup installs them" "$0 deps"
  else finding OK TOOLS "Required programs are installed" ""; fi
  # trust chain
  if [[ -z $(attest_fpr) ]]; then
    last=$(ls -1t "$BACKUP_DIR"/netboot-*.tar.gz 2>/dev/null | head -n1 || true)
    if [[ -n $last ]]; then finding FAIL ATTEST "No attestation identity here, but a backup exists" "$0 restore $(basename "$last")"
    else finding FAIL ATTEST "No attestation identity yet" "$0 attest-init"; fi
  else
    st=$(self_status)
    case "$st" in
      ok)      finding OK SELF "Script matches its signed fingerprint" "" ;;
      unset)   finding WARN SELF "Script fingerprint is not signed yet" "$0 self-sign" ;;
      changed) finding FAIL SELF "Script changed since it was signed (updated? run self-sign)" "$0 self-sign" ;;
      bad)     finding FAIL SELF "Signed script record failed verification (possible tampering)" "$0 fingerprints" ;;
    esac
  fi
  if [[ -s $(loader_pin_path) ]]; then
    if loader_pin_matches; then
      if [[ $(pin_get attested) == yes ]]; then finding INFO LOADERPIN "Loader is the GitHub build you approved (provenance verified)" ""
      else finding WARN LOADERPIN "Loader is the GitHub build you approved, but its build provenance was never checked" "$0 ipxe-fetch new"; fi
    else
      finding FAIL LOADERPIN "The loader on disk is NOT the one you approved" "$0 ipxe-fetch"
    fi
  elif [[ -s $TFTP/ipxe.efi && -f $IPXE_BUILT ]] && grep -q '^source=cloud' "$IPXE_BUILT"; then
    finding WARN LOADERTRUST "The iPXE loader came from GitHub without a saved approval" "$0 ipxe-fetch new"
  fi
  if [[ $BOOT_LOADER == shim ]]; then
    if shim_ready; then finding OK IPXE "Ubuntu's signed boot files present (Secure Boot ok)" ""
    else finding FAIL IPXE "Ubuntu's signed boot files not fetched yet" "$0 shim-fetch"; fi
  else
  [[ -s $TFTP/ipxe.efi ]] && finding OK IPXE "iPXE loader present" "" || finding FAIL IPXE "iPXE loader missing (this phone can build it itself)" "$([[ $HOST_ARCH == aarch64 && $TARGET_ARCH == x86_64 ]] && echo "$0 ipxe-phone" || echo "$0 build-ipxe")"
  fi
  iso_is_verified && finding OK ISO "$P_LABEL image verified" "" || finding FAIL ISO "$P_LABEL image not downloaded/verified" "$0 --distro $DISTRO --arch $TARGET_ARCH fetch"
  [[ -f $LAYOUT ]] && finding OK EXTRACT "Boot files extracted" "" || finding FAIL EXTRACT "Boot files not extracted" "$0 --distro $DISTRO --arch $TARGET_ARCH extract"
  if [[ -f $MANIFEST && -f $TFTP/boot.ipxe ]]; then
    finding OK CONFIG "Configured and signed" ""
    cfg_ip=$(sed -n 's|^set base http://\([0-9.]*\):.*|\1|p' "$TFTP/boot.ipxe" | head -n1)
    cur=$( ( LOG_QUIET=1; resolve_network 2>/dev/null; printf '%s %s' "$IFACE" "$PHONE_IP" ) 2>/dev/null || true )
    if [[ -z $cur || $cur == " " ]]; then finding FAIL NET "No usable network connection" "connect Wi-Fi/Ethernet"
    elif [[ ${cur#* } != "$cfg_ip" ]]; then finding WARN NETCHG "Phone address changed ($cfg_ip -> ${cur#* }); boot files must be re-signed" "$0 heal"
    else finding OK NET "Network ${cur%% *} at ${cur#* } matches the boot files" ""; fi
  else
    finding FAIL CONFIG "Not configured yet" "$0 --distro $DISTRO --arch $TARGET_ARCH configure"
  fi
  # backups
  last=$(ls -1t "$BACKUP_DIR"/netboot-*.tar.gz 2>/dev/null | head -n1 || true)
  if [[ -z $last ]]; then finding INFO BACKUP "No backup (optional: $0 backup)" ""
  else
    age=$(( ( $(date +%s) - $(file_mtime "$last") ) / 3600 ))
    (( age < 168 )) && finding OK BACKUP "Last backup $age h ago" "" || finding WARN BACKUP "Last backup is $((age/24)) days old" "$0 backup"
  fi
  [[ -s $STATE/offsite.status ]] && finding INFO OFFSITE "Offsite: $(cat "$STATE/offsite.status")" ""
  [[ -s $STATE/last-serve ]] && finding INFO SERVE "Last serve: $(cat "$STATE/last-serve")" ""
  return 0
}

print_findings() {
  local i col tag
  for i in "${!F_LVL[@]}"; do
    case "${F_LVL[$i]}" in
      OK)   col=$C_GREEN;  tag=" OK " ;;
      WARN) col=$C_YELLOW; tag="WARN" ;;
      FAIL) col=$C_RED;    tag="FAIL" ;;
      *)    col=$C_CYAN;   tag=" .. " ;;
    esac
    printf '  %s[%s]%s %s\n' "$col" "$tag" "$C_RESET" "${F_MSG[$i]}"
    if [[ -n ${F_FIX[$i]} && ${F_LVL[$i]} != OK ]]; then printf '         %sfix:%s %s\n' "$C_DIM" "$C_RESET" "${F_FIX[$i]}"; fi
  done
  return 0
}

verdict() {   # 0 ready, 1 attention
  local i bad=0
  for i in "${!F_LVL[@]}"; do [[ ${F_LVL[$i]} == FAIL ]] && bad=$((bad+1)); done
  if (( bad == 0 )); then
    printf '\n  %s%sREADY TO SERVE.%s Run: %s go\n\n' "$C_BOLD" "$C_GREEN" "$C_RESET" "$0"; return 0
  fi
  printf '\n  %s%sNEEDS ATTENTION (%d problem(s)).%s Run: %s heal   or follow the fixes above.\n\n' "$C_BOLD" "$C_RED" "$bad" "$C_RESET" "$0"; return 1
}

status() {
  load_profile && set_distro || true
  printf '%sStatus: %s / %s  (network mode %s)%s\n' "$C_BOLD" "$P_LABEL" "$TARGET_ARCH" "$DHCP_MODE" "$C_RESET"
  diagnose; print_findings; verdict
}

doctor() { status; }

# Safe repairs only. Everything here is idempotent and never touches keys, backups, or downloads.
heal_safe() {
  local did=0 d
  if [[ $(journal_count) -gt 0 ]]; then
    if journal_replay; then did=1; else
      warn "Automatic recovery is incomplete; retained the failing journal record(s) for another attempt."
      return 1
    fi
  fi
  if orphans_running; then info "Stopping leftover server processes"; kill_servers; did=1; fi
  for d in "$HTTP.new" "$STATE"/.conf.* "$MANIFEST.tmp" "$MANIFEST.fp.tmp" "$VERIFY_REC.tmp" "$VERIFY_REC.sha"; do
    [[ -e $d ]] && { rm -rf -- "$d"; did=1; ok "Removed leftover: ${d#"$ROOT"/}"; }
  done
  for d in "$HTTP".old.*; do
    [[ -e $d ]] || continue
    if [[ ! -d $HTTP ]]; then mv -T "$d" "$HTTP" && ok "Restored the previous boot files (an update was interrupted)"
    else rm -rf -- "$d"; ok "Removed leftover: ${d#"$ROOT"/}"; fi
    did=1
  done
  if [[ -d $RUN && ! -O $RUN ]]; then run_root "chown -R $(id -u):$(id -g) '$RUN'" >/dev/null 2>&1 && { ok "Fixed ownership of $RUN"; did=1; }; fi
  if [[ -f $DNSMASQ_CONF && ! -f $LIB/httpd.py ]]; then write_libs; ok "Rewrote helper programs"; did=1; fi
  if [[ -s $(loader_pin_path) ]] && ! loader_pin_matches; then
    info "The loader is missing or changed. Restoring the exact one you approved."
    if ( ipxe_fetch ) >/dev/null 2>&1; then ok "Approved loader restored"; did=1; else warn "Could not restore it now (offline?). Run: $0 ipxe-fetch"; fi
  fi
  (( did )) || ok "Nothing needed fixing"
  log_event INFO "heal_safe did=$did"
  return 0
}

heal() {
  load_profile && set_distro || true
  info "Checking and repairing (safe fixes only; nothing is deleted that you cannot rebuild)"
  heal_safe
  diagnose
  local i netchg=0
  for i in "${!F_TAG[@]}"; do [[ ${F_TAG[$i]} == NETCHG ]] && netchg=1; done
  if (( netchg )); then
    info "The phone's address changed. Re-signing the boot files for the new address"
    if ( configure ) >/dev/null 2>&1; then ok "Boot files updated for the new address"; else warn "Could not update automatically. Run: $0 configure"; fi
    diagnose
  fi
  print_findings
  verdict || {
    local setup_bad=0
    for i in "${!F_LVL[@]}"; do
      [[ ${F_LVL[$i]} == FAIL ]] || continue
      case "${F_TAG[$i]}" in TOOLS|ATTEST|IPXE|LOADERPIN|ISO|EXTRACT|CONFIG) setup_bad=1 ;; esac
    done
    if (( setup_bad )) && [[ -t 0 ]]; then
      say "The missing pieces are setup steps. The guide does them in the right order and skips what is done."
      ask_yn "Run the guided setup now?" y && GUIDE_WELCOMED=1 guided
    fi
    return 1
  }
}

go_cmd() {
  load_profile && set_distro || true
  info "go: $P_LABEL / $TARGET_ARCH, network mode $DHCP_MODE"
  heal_safe
  diagnose
  local i hard=0
  for i in "${!F_LVL[@]}"; do
    if [[ ${F_TAG[$i]} == NETCHG ]]; then
      info "Phone address changed; re-signing boot files"
      ( configure ) >/dev/null 2>&1 && ok "Boot files updated" || die "$E_ENV" "Could not re-sign for the new address. Run: $0 configure"
    elif [[ ${F_LVL[$i]} == FAIL && ${F_TAG[$i]} != SELF ]]; then
      hard=1; err "${F_MSG[$i]}"; [[ -n ${F_FIX[$i]} ]] && next_step "${F_FIX[$i]}"
    fi
  done
  (( hard == 0 )) || die "$E_ENV" "Not ready to serve. Run '$0 status' for the full picture."
  start_prepared_server
}

# =============================================================================
# Inside a proot Linux on the phone: build the loader for the Termux install
# =============================================================================
proot_build_flow() {
  echo
  box \
    "YOU ARE INSIDE A PROOT LINUX ON THE PHONE" \
    "" \
    "This environment can compile the loader but cannot run the PXE" \
    "server (no access to the phone's network or ports 67/69)." \
    "" \
    "Important: the loader must contain the certificate of the install" \
    "that will SERVE, i.e. your Termux one. Keys made in here are not" \
    "used. So we build with a copy of Termux's PUBLIC certificate."
  echo
  say "${C_BOLD}Step A, in Termux (not here):${C_RESET} copy the public certificate into this environment"
  say "  cp ~/netboot/attest/ca.crt \"\$PREFIX\"/var/lib/proot-distro/installed-rootfs/*/root/ca.crt"
  hint "If you have more than one proot Linux, replace * with this one's folder name."
  echo
  local ca="${TRUST_CA:-/root/ca.crt}" ans
  read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Path to that ca.crt inside this environment [$ca]: " ans || ans=""
  ca=${ans:-$ca}
  [[ -s $ca ]] || die "$E_ENV" "No file at $ca. Do Step A in Termux first, then run: $0 proot-build"
  if grep -q 'PRIVATE KEY' "$ca"; then die "$E_INTEGRITY" "That file contains a PRIVATE KEY. Never copy private keys around. Use ca.crt only."; fi
  openssl x509 -in "$ca" -noout -text 2>/dev/null | grep -q 'CA:TRUE' || die "$E_INTEGRITY" "$ca is not a CA certificate. Copy ~/netboot/attest/ca.crt from Termux."
  ok "Certificate: $(openssl x509 -in "$ca" -noout -fingerprint -sha256 | cut -d= -f2 | cut -c1-23)..."
  if ! have_cross_gcc && [[ $TARGET_ARCH == x86_64 && $(uname -m) == aarch64 ]]; then
    ask_yn "Install the x86_64 compiler and build tools now?" y || return 0
    ( deps ) || die "$E_ENV" "Tool install failed. See the messages above."
  fi
  say "Building. On a phone this takes roughly 20 to 45 minutes."
  ( export TRUST_CA="$ca" FALLBACK_SERVER=""; build_ipxe ) || die "$E_ENV" "The build did not finish. Run $0 proot-build again."
  echo
  box \
    "DONE. NOW, BACK IN TERMUX:" \
    "" \
    "mkdir -p ~/loader" \
    "cp \"\$PREFIX\"/var/lib/proot-distro/installed-rootfs/*$TFTP/ipxe.efi ~/loader/" \
    "cp \"\$PREFIX\"/var/lib/proot-distro/installed-rootfs/*$TFTP/undionly.kpxe ~/loader/" \
    "cd ~/netboot-android && ./netboot-android.sh import-ipxe ~/loader" \
    "" \
    "import-ipxe checks that the loader contains your certificate."
  echo
}

# =============================================================================
# Easy mode: the zero-argument screen, one plain question, and a one-tap shortcut
# =============================================================================
pick_goal() {
  local c="" valid=0
  say "${C_BOLD}What do you want to do?${C_RESET}"
  say "  1) Rescue or repair a PC          ${C_DIM}(SystemRescue: small and fast, about 4 GB of RAM)${C_RESET}"
  say "  2) Try a full desktop             ${C_DIM}(Ubuntu: about 10 GB of RAM)${C_RESET}"
  say "  3) Windows Setup                  ${C_DIM}(current Microsoft Windows 11 x64 installer)${C_RESET}"
  say "  4) Something else                 ${C_DIM}(shows the full list)${C_RESET}"
  if [[ $ASSUME_YES == 1 ]]; then
    if [[ " ${CLI_SET:-} " == *" DISTRO "* ]]; then
      case "$DISTRO" in
        systemrescue) c=1 ;;
        ubuntu|ubuntu24) c=2 ;;
        windows|win11) c=3 ;;
        *) die "$E_USAGE" "--yes cannot guess this target. Choose it explicitly with --distro, then retry." ;;
      esac
    elif [[ -r $PROFILE ]]; then
      case "$DISTRO" in
        systemrescue) c=1 ;;
        ubuntu|ubuntu24) c=2 ;;
        windows|win11) c=3 ;;
        *) die "$E_USAGE" "--yes cannot change this saved target automatically. Run the guide interactively." ;;
      esac
    else
      die "$E_USAGE" "--yes needs an explicit --distro or a saved target; it will not choose an operating system for you."
    fi
  else
    while (( ! valid )); do
      read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Choose 1, 2, 3, or 4 (no default): " c || c=q
      case "$c" in
        1|2|3|4) valid=1 ;;
        q|Q) return 1 ;;
        *) warn "Choose 1, 2, 3, or 4. Nothing has been selected." ;;
      esac
    done
  fi
  case "$c" in
    2) DISTRO=ubuntu; TARGET_ARCH=x86_64 ;;
    3) DISTRO=windows; TARGET_ARCH=x86_64 ;;
    4) choose_target; choose_mode ;;
    *) DISTRO=systemrescue; TARGET_ARCH=x86_64 ;;
  esac
  set_distro
  save_profile
  ok "OK: $P_LABEL"
}

pc_instructions() {
  local sb1="Secure Boot: this distro has no signed network route," sb2="so turn it OFF for this one (only Ubuntu works with it on)."
  if [[ $BOOT_LOADER == shim ]]; then sb1="Do NOT touch Secure Boot. Leave it exactly as it is."; sb2="(Very old BIOS-only PCs cannot network-boot this way.)"; fi
  echo
  box \
    "NOW, ON THE PC YOU WANT TO BOOT:" \
    "" \
    "1. Plug it into the same network (or cable) as this phone." \
    "2. Turn it on and tap the boot-menu key right away:" \
    "     Dell F12   HP F9 or Esc   Lenovo F12 or Enter, then F12" \
    "     Asus F8 or Esc   Acer F12   Microsoft Surface: hold Volume Down" \
    "     (not sure? try F12, then Esc, then F2 to open settings)" \
    "3. Pick: Network, PXE, or IPv4 Network Boot. UEFI is fine." \
    "4. If it will not list network boot: in settings turn ON" \
    "   network boot, then try again." \
    "" \
    "$sb1" \
    "$sb2" \
    "A good sign: text scrolls here when the PC asks for its files." \
    "Stop the server with Ctrl+C when the PC has booted."
  echo
}

shortcut_cmd() {
  local dir="$HOME/.shortcuts" f
  mkdir -p "$dir"
  f="$dir/Boot-a-PC"
  atomic_write "$f" <<EOF
#!/usr/bin/env bash
# Created by netboot-android.sh: one tap starts serving with your saved settings.
exec "$SELF" --yes go
EOF
  chmod 700 "$f"
  ok "Created the one-tap shortcut: $f"
  say "To use it on Android:"
  say "  1. Install the free app Termux:Widget (same place you got Termux)."
  say "  2. Long-press your home screen > Widgets > Termux:Widget > add it."
  say "  3. Tap 'Boot-a-PC' in that widget. That is it."
  hint "Classic PXE needs root. Stock Termux can use Windows HTTP Boot only with router/UEFI support."
}

# Picks the one screen that makes sense for the current state.
# Everything in order, skipping what is already done
run_all() {
  once() { local d=$1; shift; if [[ $GUIDE_REDO != 1 ]] && "$d"; then info "Already done, skipping: $1"; else "$@"; fi; }
  once g_done_deps deps
  once g_done_attest attest_init
  once g_done_sign self_sign
  once g_done_pins pins_refresh
  if (( IS_TERMUX )) && [[ $TARGET_ARCH == x86_64 && $(uname -m) == aarch64 ]]; then
    once g_done_ipxe ipxe_phone
  else
    once g_done_ipxe build_ipxe
  fi
  fetch
  once g_done_extract extract
  once g_done_configure configure
  once g_done_report attest_report
  start_prepared_server
}

root_access_available() {
  [[ $(id -u) -eq 0 ]] && return 0
  (( IS_ANDROID )) && command -v su >/dev/null 2>&1 \
    && [[ $(su -c 'id -u' 2>/dev/null || true) == 0 ]]
}

rootless_windows_http_available() {
  (( IS_ANDROID && IS_TERMUX )) \
    && [[ $DISTRO == windows || $DISTRO == win11 ]] \
    && [[ $TARGET_ARCH == x86_64 && ( $DHCP_MODE == proxy || $DHCP_MODE == auto ) ]] \
    && ! root_access_available
}

start_prepared_server() {
  if rootless_windows_http_available; then
    info "No root is available. Starting verified Windows HTTP Boot only; DHCP/TFTP/PXE discovery are not provided."
    serve_http_only
  else
    serve
  fi
}

easy_home() {
  if [[ ! -t 0 || ! -t 1 ]]; then interactive; return; fi
  if (( IS_PROOT )); then proot_build_flow; return; fi
  local i key setup_bad=0 note="" fixcmd=""
  load_profile && set_distro || true
  clear 2>/dev/null || true
  banner
  if [[ ! -r $PROFILE && -z $(attest_fpr) ]]; then
    box \
      "FIRST TIME HERE? I'll set everything up for you." \
      "" \
      "It takes about 20-40 minutes, mostly downloading." \
      "You only answer a couple of simple questions." \
      "Nothing is deleted. Type q at any question to stop."
    echo
    ask_yn "Start now?" y || { info "OK. Run me again whenever you are ready."; return 0; }
    echo
    pick_goal || { info "No target selected. Nothing was started."; return 0; }
    GUIDE_WELCOMED=1 guided
    return 0
  fi
  diagnose
  for i in "${!F_LVL[@]}"; do
    [[ ${F_LVL[$i]} == FAIL ]] || continue
    case "${F_TAG[$i]}" in
      TOOLS|ATTEST|IPXE|LOADERPIN|ISO|EXTRACT|CONFIG) setup_bad=1; note=${note:-${F_MSG[$i]}} ;;
      SELF) note=${F_MSG[$i]}; fixcmd=self ;;
      *) note=${note:-${F_MSG[$i]}}; fixcmd=${fixcmd:-heal} ;;
    esac
  done
  if (( setup_bad )); then
    box "SETUP ISN'T FINISHED" "" "$note"
    echo
    ask_yn "Continue the guided setup (it skips what is already done)?" y && guided
    return 0
  fi
  if [[ $fixcmd == self ]]; then
    self_check_soft || true
    return 0
  fi
  if [[ -n $fixcmd ]]; then
    box "ONE THING NEEDS ATTENTION" "" "$note"
    echo
    if ask_yn "Try to fix it automatically?" y; then heal || true; fi
    return 0
  fi
  heal_safe >/dev/null 2>&1 || true
  box \
    "READY.  $P_LABEL" \
    "" \
    "b = boot this verified choice   w = set up Windows" \
    "m = full menu                   Enter = do nothing" \
    "s = status                 q = quit"
  echo
  read -r -p "${C_BOLD}${C_BLUE}>${C_RESET} " key || key=q
  case "${key,,}" in
    b)   with_lock go_cmd ;;
    w)   DISTRO=windows; TARGET_ARCH=x86_64; set_distro; save_profile; GUIDE_WELCOMED=1; guided ;;
    m)   interactive ;;
    s)   status || true ;;
    "")  info "Nothing was started. Press b to start the verified selection." ;;
    *)   info "Bye." ;;
  esac
}

# =============================================================================
# Guided mode: walks through everything, one plain step at a time
# =============================================================================
GSTEP=0; GTOTAL=13

say()  { printf '%s\n' "$*"; }
hint() { printf '%s    %s%s\n' "$C_DIM" "$*" "$C_RESET"; }

# ask_yn "Question" y|n   (Enter takes the default; q quits safely)
ask_yn() {
  local q=$1 d=${2:-y} a h="[y/N]"
  [[ $d == y ]] && h="[Y/n]"
  if [[ $ASSUME_YES == 1 ]]; then   # --yes takes the suggested answer; it never overrides a "no" default
    printf '%s %s %s\n' "$q" "$h" "(--yes: ${d})"; [[ $d == y ]]; return
  fi
  while true; do
    read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} $q $h " a || { echo; a=""; }
    a=${a,,}
    case "$a" in
      "")     [[ $d == y ]]; return ;;
      y|yes)  return 0 ;;
      n|no)   return 1 ;;
      q|quit) echo; info "Stopped. Nothing is half-done. Start the guide again any time."; exit 0 ;;
      *)      warn "Please type y, n, or q to quit" ;;
    esac
  done
}

gstep_head() {
  GSTEP=$((GSTEP+1))
  printf '\n%s== Step %d of %d: %s ==%s\n' "${C_BOLD}${C_CYAN}" "$GSTEP" "$GTOTAL" "$1" "$C_RESET"
  shift
  local l; for l in "$@"; do say "$l"; done
}

# guided_run "Title" "Plain explanation" DONE_CHECK_FUNCTION|"" command args...

# In the guide, "something is missing" is expected before the next steps install it.
# Real blockers (root, storage, network) still stop and offer Retry.
check_soft() {
  local log rc=0
  log=$(mktemp)
  check 2>&1 | tee "$log" || true
  if ! grep -q 'required check' "$log"; then rm -f "$log"; return 0; fi
  if grep -qE 'No root|FAT/exFAT|No usable network|only [0-9]+ MB free' "$log"; then rc=1; fi
  rm -f "$log"
  echo
  if (( rc )); then
    err "Something above must be fixed first (root, storage, or network). Fix it, then choose Retry."
    return 1
  fi
  info "That is OK. The missing items are exactly what the next steps set up. Carrying on."
  return 0
}

guided_run() {
  local title=$1 why=$2 donefn=$3 a; shift 3
  # A finished step is skipped on its own. Use --redo to be offered it again.
  if [[ -n $donefn && $GUIDE_REDO != 1 ]] && "$donefn"; then
    GSTEP=$((GSTEP+1)); GUIDE_SKIPPED=$((GUIDE_SKIPPED+1))
    printf '%s[+]%s Step %d of %d: %s %s(already done, skipping)%s\n' "$C_GREEN" "$C_RESET" "$GSTEP" "$GTOTAL" "$title" "$C_DIM" "$C_RESET"
    return 0
  fi
  gstep_head "$title" "$why"
  if [[ -n $donefn ]] && "$donefn"; then
    ok "Already done."
    ask_yn "Do it again anyway?" n || return 0
  else
    ask_yn "Do this step now?" y || { warn "Skipped. Later steps may need it."; return 0; }
  fi
  while true; do
    if ( with_lock "$@" ); then ok "Finished: $title"; return 0; fi
    err "That step did not finish. Read the message above."
    read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} [r]etry, [s]kip, or [q]uit? " a || a=s
    case "${a,,}" in
      r|retry) ;;
      q|quit)  exit 0 ;;
      *)       warn "Skipped. You can run it later from the menu."; return 0 ;;
    esac
  done
}

g_done_deps()    { [[ -z $(missing_tools) ]]; }
g_done_check()   {   # the pre-flight only matters on a first run or when the basics are broken
  g_done_deps && [[ -n $(attest_fpr) ]] || return 1
  diagnose
  local i
  for i in "${!F_LVL[@]}"; do
    [[ ${F_LVL[$i]} == FAIL ]] || continue
    case "${F_TAG[$i]}" in DISK|FSTYPE|TOOLS) return 1 ;; esac
  done
  return 0
}
g_done_attest()  { [[ -n $(attest_fpr) ]]; }
g_done_sign()    { [[ $(self_status) == ok ]]; }
g_done_pins() {   # every server we talk to already has a valid pin
  local h
  for h in $(pin_hosts_for_target); do
    [[ -n $(active_pins "$h") ]] || return 1
  done
  return 0
}
g_done_ipxe() {
  if [[ $BOOT_LOADER == shim ]]; then
    shim_ready
  elif rootless_windows_http_available; then
    local ip
    resolve_network >/dev/null 2>&1 || return 1
    [[ -s $IPXE_BUILT ]] \
      && grep -Fqx "fallback_server=$PHONE_IP" "$IPXE_BUILT" \
      && grep -Fqx "http_port=$HTTP_PORT" "$IPXE_BUILT" \
      && [[ -s $TFTP/ipxe.efi ]]
  else
    [[ -s $TFTP/ipxe.efi ]]
  fi
}
g_done_fetch()   { iso_is_verified; }
g_done_extract() {   # the layout record exists and the files it names are really there
  [[ -f $LAYOUT ]] || return 1
  ( KERNEL_REL=""; INITRD_REL=""; ROOTFS_REL=""
    # shellcheck disable=SC1090
    source "$LAYOUT"
    [[ -s $HTTP/$KERNEL_REL && -s $HTTP/$INITRD_REL ]] && { [[ -z $ROOTFS_REL ]] || [[ -s $HTTP/$ROOTFS_REL ]]; } )
}
g_done_configure() {   # configured for the current network, the chosen loader, and the current extraction
  local cfg_ip cur conf="$STATE/$DISTRO-$TARGET_ARCH.config"
  [[ -f $MANIFEST && -f $TFTP/boot.ipxe && -f $conf ]] || return 1
  [[ -f $LAYOUT && ! $LAYOUT -nt $MANIFEST ]] || return 1
  if [[ $BOOT_LOADER == shim ]]; then
    grep -q 'loader=shim' "$conf" || return 1
  else
    ! grep -q 'loader=shim' "$conf" || return 1
  fi
  cfg_ip=$(sed -n 's|^set base http://\([0-9.]*\):.*|\1|p' "$TFTP/boot.ipxe" | head -n1)
  cur=$( ( LOG_QUIET=1; resolve_network >/dev/null 2>&1 && printf '%s' "$PHONE_IP" ) 2>/dev/null || true )
  [[ -n $cur && $cur == "$cfg_ip" ]]
}
g_done_report() {   # a signed report newer than the current configuration
  local latest
  latest=$(ls -1t "$ATTEST"/reports/*.asc 2>/dev/null | head -n1 || true)
  [[ -n $latest && -f $MANIFEST && ! $MANIFEST -nt $latest ]]
}

guided_ipxe() {
  local host_cpu c
  if g_done_ipxe && [[ $GUIDE_REDO != 1 ]]; then
    GSTEP=$((GSTEP+1)); GUIDE_SKIPPED=$((GUIDE_SKIPPED+1))
    printf '%s[+]%s Step %d of %d: Boot loader %s(already in place, skipping)%s\n' "$C_GREEN" "$C_RESET" "$GSTEP" "$GTOTAL" "$C_DIM" "$C_RESET"
    return 0
  fi
  if rootless_windows_http_available; then
    host_cpu=$(uname -m); [[ $host_cpu == aarch64 ]] && host_cpu=arm64
    gstep_head "Build the rootless HTTP Boot loader" \
      "Stock Android cannot run DHCP/TFTP. This loader uses the phone's LAN address and HTTP port," \
      "and the router or PC UEFI must support an HTTP Boot URL."
    if [[ $host_cpu == "$TARGET_ARCH" ]]; then
      ( build_ipxe ) && ok "iPXE built for rootless HTTP Boot" || warn "Build did not finish. Run it again from the menu."
    else
      ( ipxe_phone ) && ok "iPXE built for rootless HTTP Boot" || warn "Build did not finish. Run it again from the menu."
    fi
    return 0
  fi
  gstep_head "Get the network-boot loader (iPXE)" \
    "iPXE is the tiny program the PC runs first. It is built with YOUR key inside," \
    "so it only boots files you signed. Building takes 10-30 minutes on a phone."
  if g_done_ipxe; then ok "Already done."; ask_yn "Do it again anyway?" n || return 0; fi
  if shim_supported; then
    echo
    say "${C_BOLD}Ubuntu can use its own signed boot files, which is the easy way:${C_RESET}"
    say "  1) Ubuntu's signed boot files  ${C_GREEN}recommended: nothing to build, ready in about a minute${C_RESET}"
    hint "   You never touch Secure Boot, on or off. For UEFI PCs (almost all since about 2012), not very old BIOS-only ones."
    say "  2) iPXE with your own certificate  ${C_DIM}(a signed chain you control; has to be built or fetched)${C_RESET}"
    read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Choose 1 or 2 [1]: " c || c=""
    if [[ ${c:-1} != 2 ]]; then
      BOOT_LOADER=shim; BOOT_LOADER_AUTO=0; save_profile
      ( shim_fetch ) && ok "Ubuntu's signed boot files are ready" || warn "That did not finish. Run it again: $0 shim-fetch"
      return 0
    fi
    BOOT_LOADER=ipxe; BOOT_LOADER_AUTO=0; save_profile
  fi
  host_cpu=$(uname -m); [[ $host_cpu == aarch64 ]] && host_cpu=arm64
  if [[ $host_cpu == "$TARGET_ARCH" ]]; then
    hint "This device matches the PC's CPU ($TARGET_ARCH), so building here works and keeps everything on this device."
    say "  1) Build it here (slow on a phone, but automatic)  ${C_GREEN}recommended${C_RESET}"
    say "  2) I built it on another computer I control: import it"
    say "  3) One-time build on GitHub, then pinned and verified"
    say "  4) Skip for now"
    read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Choose 1-4 [1]: " c || c=""
    case "${c:-1}" in
      1) ( build_ipxe ) && ok "iPXE built" || warn "Build did not finish. Run it again from the menu." ;;
      2) guided_ipxe_import ;;
      3) ipxe_cloud ;;
      *) warn "Skipped. configure will stop until iPXE is in place." ;;
    esac
  else
    hint "This phone is $host_cpu and the PC is $TARGET_ARCH, so it cannot compile the loader the normal way."
    say "  1) One-time build on GitHub, then pinned and verified  ${C_GREEN}default, about 5 minutes${C_RESET}"
    say "  2) Build it on this phone with an x86_64 compiler (slow, nothing leaves the phone)"
    say "  3) Build it on a $TARGET_ARCH Linux computer I control, then import it"
    say "  4) Skip for now"
    read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Choose 1-4 [1]: " c || c=""
    case "${c:-1}" in
      1) ipxe_cloud ;;
      2) ipxe_phone ;;
      3) ipxe_own_machine_help; guided_ipxe_import ;;
      *) warn "Skipped. configure will stop until iPXE is in place." ;;
    esac
  fi
}

ipxe_phone() {   # set up the compiler if needed, then build
  if ! xbox_ready; then
    say "First time only: this downloads a small Debian environment (about 600 MB) and an x86_64 compiler."
    ask_yn "Set it up now?" y || { warn "Skipped."; return 0; }
    ( xbox_setup ) || { warn "Setup did not finish. Run it again; it resumes."; return 1; }
  fi
  say "Building the loader on this phone. This is the slow part: about 20-45 minutes."
  hint "Keep the screen on and Termux unrestricted; if it stops, run the same step again."
  ( build_ipxe ) && ok "iPXE built on this phone" || warn "Build did not finish. Run it again from the menu."
}

ipxe_own_machine_help() {
  echo
  box \
    "BUILD THE LOADER ON A COMPUTER YOU CONTROL" \
    "" \
    "On any $TARGET_ARCH Linux computer:" \
    "1. Get this script there (same file as on the phone)." \
    "2. Copy ONLY your public certificate from the phone:" \
    "     $ATTEST/ca.crt" \
    "   (never copy anything else from that folder)" \
    "3. Check both copies match: run  ./netboot-android.sh fingerprints" \
    "   on both and compare the lines." \
    "4. On the computer run:" \
    "     TRUST_CA=ca.crt ./netboot-android.sh --arch $TARGET_ARCH build-ipxe" \
    "5. Copy ipxe.efi and undionly.kpxe from its ~/netboot/tftp back to" \
    "   a folder on this phone."
  echo
  hint "Phone to computer tips: termux-setup-storage then copy into ~/storage/downloads, or use scp."
  read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Press Enter when the two files are on this phone: " _ || true
}

guided_ipxe_import() {
  local dir
  read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Folder holding ipxe.efi and undionly.kpxe: " dir || dir=""
  ( import_ipxe "$dir" ) && ok "iPXE imported" || warn "Import did not finish. Check the folder and retry from the menu."
}

# ---- offsite backup wizard ---------------------------------------------------
save_setting() {   # NAME value -> $STATE/backup.conf (plain text, mode 600)
  local name=$1 val=$2 f="$STATE/backup.conf" tmp
  [[ $val != *\'* && $val != *$'\n'* ]] || { warn "Not saving $name: unsupported character in the value"; return 1; }
  mkdir -p "$STATE"
  tmp=$(mktemp "$STATE/.conf.XXXXXX")
  { [[ -f $f ]] && grep -v "^$name=" "$f" || true; printf "%s='%s'\n" "$name" "$val"; } > "$tmp"
  chmod 600 "$tmp"; mv -f "$tmp" "$f"
  printf -v "$name" '%s' "$val"
}

offsite_wizard() {
  local pf r remotes pick cf
  printf '\n%s== Offsite backups: Google One (Drive) and/or Terabox ==%s\n' "${C_BOLD}${C_CYAN}" "$C_RESET"
  say "Every backup is already saved on this device. This adds a second, encrypted copy"
  say "in the cloud, so losing the phone does not lose your keys. Totally optional."
  hint "Your files are locked with a passphrase BEFORE they leave the device."
  ask_yn "Set up cloud copies now?" y || { info "No problem. Run this again from the menu any time."; return 0; }

  # 1. passphrase
  pf=${BACKUP_GPG_PASSFILE:-$HOME/.netboot-backup-pass}
  if [[ -s $pf ]]; then
    ok "Passphrase file found: $pf"
  else
    say ""
    say "${C_BOLD}Passphrase.${C_RESET} I will make a long random one and keep it in a private file."
    warn "WRITE IT DOWN somewhere safe (a password manager). Without it the cloud copies cannot be opened."
    if ask_yn "Create it now?" y; then
      ( umask 077; head -c 32 /dev/urandom | base64 | tr -d '\n=' > "$pf" ) || { err "Could not write $pf"; return 1; }
      chmod 600 "$pf"
      box "YOUR BACKUP PASSPHRASE (save it now)" "" "$(cat "$pf")" ""
      read -r -p "Press Enter once you have saved it... " _ || true
    else
      warn "Without a passphrase nothing is uploaded. Local backups still work."
      return 0
    fi
  fi
  save_setting BACKUP_GPG_PASSFILE "$pf"

  # 2. Google Drive
  say ""
  say "${C_BOLD}Google One storage${C_RESET} (this is your Google Drive space; uses the official rclone tool)."
  if ask_yn "Use Google One / Drive?" y; then
    if ! command -v rclone >/dev/null 2>&1; then
      if (( IS_TERMUX )); then
        ask_yn "rclone is not installed. Install it now (pkg install rclone)?" y && { pkg install -y rclone || warn "Install failed"; }
      else
        warn "rclone is not installed. Install it with your package manager, then run this again."
      fi
    fi
    if command -v rclone >/dev/null 2>&1; then
      remotes=$(rclone listremotes 2>/dev/null || true)
      if [[ -z $remotes ]]; then
        say "No cloud account is linked yet. Next I will open rclone's setup:"
        hint "Choose: n (new remote) > name it gdrive > type: drive > scope: drive.file > accept the defaults."
        hint "No browser on this device? Answer 'n' to auto config and follow its instructions."
        ask_yn "Open rclone setup now?" y && rclone config
        remotes=$(rclone listremotes 2>/dev/null || true)
      fi
      if [[ -n $remotes ]]; then
        say "Linked accounts:"; printf '  %s\n' $remotes
        read -r -p "${C_BOLD}${C_BLUE}?${C_RESET} Which one? (name with the colon, e.g. gdrive:) " pick || pick=""
        if grep -qxF "$pick" <<<"$remotes"; then
          save_setting GDRIVE_REMOTE "${pick}netboot-backups" && ok "Google Drive will receive backups in the folder netboot-backups"
        else
          warn "Not a linked account. Skipping Google Drive."
        fi
      fi
    fi
  fi

  # 3. Terabox
  say ""
  say "${C_BOLD}Terabox${C_RESET} (unofficial open-source tool; logs in with your 'ndus' cookie, like a password)."
  if ask_yn "Use Terabox?" n; then
    if [[ ! -x ${TBC_BIN:-$SRC_DIR/tbc-bin} ]]; then
      if command -v go >/dev/null 2>&1; then
        ask_yn "Build the Terabox tool now (pinned version)?" y && { ( terabox_install ) || warn "Build failed"; }
      else
        warn "Go 1.24+ is needed to build it. Install Go, then run this again."
      fi
    fi
    cf=${TERABOX_COOKIE_FILE:-$HOME/.terabox-cookie}
    if [[ ! -s $cf ]]; then
      say "Log in at terabox.com in a browser, open developer tools > Storage/Cookies, copy the value of 'ndus'."
      read -r -s -p "${C_BOLD}${C_BLUE}?${C_RESET} Paste it here (hidden), or press Enter to skip: " r || r=""; echo
      if [[ -n $r ]]; then ( umask 077; printf 'ndus=%s\n' "${r#ndus=}" > "$cf" ); chmod 600 "$cf"; ok "Saved to $cf"; fi
    fi
    if [[ -s $cf && -x ${TBC_BIN:-$SRC_DIR/tbc-bin} ]]; then
      save_setting TERABOX_COOKIE_FILE "$cf" && ok "Terabox will receive backups in /netboot-backups"
    else
      warn "Terabox is not fully set up, so it is skipped."
    fi
  fi

  # 4. automatic backups: off unless you say so
  say ""
  if ask_yn "Also take a backup automatically before each serve? (otherwise only when you run: $0 backup)" n; then
    save_setting AUTO_BACKUP 1 && ok "Automatic backups are ON"
  else
    save_setting AUTO_BACKUP 0
    info "Backups will only happen when you ask: $0 backup"
  fi

  # 5. test
  say ""
  if [[ -n ${GDRIVE_REMOTE:-}${TERABOX_COOKIE_FILE:-} ]] && ask_yn "Take a one-off test backup now to try the cloud copy?" n; then
    ( backup_create test ) || warn "The test did not finish. Your settings are saved; fix the issue and test again from the menu."
  fi
  ok "Settings saved in $STATE/backup.conf. serve and clean will use them automatically."
}

guided() {
  [[ -t 0 || $ASSUME_YES == 1 ]] || die "Guided mode needs a terminal. Run it directly in Termux or a shell."
  if (( IS_PROOT )); then proot_build_flow; return; fi
  if [[ ${GUIDE_WELCOMED:-0} != 1 ]]; then
    clear 2>/dev/null || true
    printf '\n'
    box \
      "WELCOME. I will walk you through, one small step at a time." \
      "" \
      "- Every step says what it does, in plain words." \
      "- Press Enter to accept the suggested answer (shown in capitals)." \
      "- Next, you can keep or change the saved system." \
      "- Type q at any question to stop safely." \
      "- Nothing is deleted. Backups are optional and only" \
      "  happen when you ask (the backup step, or --backup)."
    say ""
    ask_yn "Ready to begin? (then choose the boot system)" y || { info "OK. Come back any time."; return 0; }
  fi

  load_profile && set_distro || true
  gstep_head "Choose what to boot" \
    "Current choice: $P_LABEL on a $TARGET_ARCH PC."
  if [[ -r $PROFILE ]]; then
    if ! ask_yn "Keep this saved choice?" y; then
      pick_goal || { info "No target selected. Setup stopped safely."; return 0; }
    fi
  else
    pick_goal || { info "No target selected. Setup stopped safely."; return 0; }
  fi

  guided_run "Check this device" \
    "Looks for root, tools, free space and network. Safe: it only reads things. (under a minute)" g_done_check check_soft
  guided_run "Install the tools needed" \
    "Installs packages such as dnsmasq, python, gpg. Needs internet. (2-5 minutes)" g_done_deps deps
  guided_run "Create your private keys" \
    "Makes a signing key and a small certificate authority that live only on this device." g_done_attest attest_init
  guided_run "Sign this script" \
    "Records the script's fingerprint so any later tampering is noticed." g_done_sign self_sign
  guided_run "Check the download servers" \
    "Confirms each vendor's server identity against public logs before trusting it. (about a minute)" g_done_pins pins_refresh
  guided_ipxe
  if [[ $DISTRO == windows || $DISTRO == win11 ]]; then
    guided_run "Get and verify the Windows ISO" \
      "Uses Microsoft's current x64 ISO and published SHA-256. If Microsoft's link service blocks downloads, download from the official page and give the file path. No ISO is ready until its bytes match a trusted hash." g_done_fetch fetch
  else
    guided_run "Download and verify the Linux image" \
      "Downloads $P_LABEL and checks the vendor's signature. Large download, so use Wi-Fi. (10-40 minutes; safe to stop and resume)" g_done_fetch fetch
  fi
  guided_run "Unpack the boot files" \
    "Pulls the kernel and files the PC needs out of the image. (1-5 minutes)" g_done_extract extract
  guided_run "Sign and prepare everything" \
    "Signs the boot files with your key and writes the server settings for your current network." g_done_configure configure

  if [[ -f $STATE/offsite.asked && $GUIDE_REDO != 1 ]]; then
    GSTEP=$((GSTEP+1)); GUIDE_SKIPPED=$((GUIDE_SKIPPED+1))
    printf '%s[+]%s Step %d of %d: Cloud backups %s(already decided, skipping; change with: %s backup-setup)%s\n' "$C_GREEN" "$C_RESET" "$GSTEP" "$GTOTAL" "$C_DIM" "$0" "$C_RESET"
  else
    gstep_head "Cloud backups (optional)" \
      "Adds an encrypted offsite copy of your keys and settings to Google One and/or Terabox."
    offsite_wizard
    : > "$STATE/offsite.asked"
  fi

  guided_run "Write the signed report" \
    "A signed record of everything above that you can re-check later." g_done_report attest_report

  (( GUIDE_SKIPPED == 0 )) || info "Skipped $GUIDE_SKIPPED step(s) that were already done. (--redo shows them again.)"
  gstep_head "Start the boot server" \
    "Connect the PC to the same private network and set its firmware to the supported network-boot method." \
    "Press Ctrl+C here to stop the server."
  hint "No backup is taken unless you ask for one (./netboot-android.sh backup, or --backup)."
  if ask_yn "Start the server now?" n; then
    run_step start_prepared_server
  else
    info "Nothing was started. Choose 'Start the PXE server' when you are ready."
  fi
}

# =============================================================================
# Interactive mode
# =============================================================================
run_step() {
  if ( with_lock "$@" ); then echo; ok "Step complete"; else echo; warn "Step did not finish. Read the messages above, fix the issue, and retry."; fi
  echo
}

choose_target() {
  local choice
  echo "Select the CPU of the machine that will boot:"
  select choice in "x86_64  (Intel/AMD PCs and most laptops)" "arm64   (ARM64 machines)"; do
    case "$REPLY" in
      1) TARGET_ARCH=x86_64; break ;;
      2) TARGET_ARCH=arm64; break ;;
      *) warn "Enter 1 or 2" ;;
    esac
  done
  echo "Select the OS or installer:"
  select choice in \
    "ubuntu        Ubuntu 26.04.1 desktop        (x86_64, arm64)" \
    "ubuntu24      Ubuntu 24.04.5.1 desktop      (x86_64)" \
    "debian        Debian 13.7 live standard     (x86_64)" \
    "fedora        Fedora Workstation 44 live    (x86_64)" \
    "arch          Arch Linux latest             (x86_64)" \
    "systemrescue  SystemRescue 13.02            (x86_64)" \
    "parrot        Parrot Security 7.4           (x86_64, arm64)" \
    "windows       Windows Setup from a WIM-based ISO (x86_64)"; do
    case "$REPLY" in
      1) DISTRO=ubuntu; break ;;
      2) DISTRO=ubuntu24; break ;;
      3) DISTRO=debian; break ;;
      4) DISTRO=fedora; break ;;
      5) DISTRO=arch; break ;;
      6) DISTRO=systemrescue; break ;;
      7) DISTRO=parrot; break ;;
      8) DISTRO=windows; break ;;
      *) warn "Enter a number from 1 to 8" ;;
    esac
  done
  if [[ ( $DISTRO == win11 || $DISTRO == windows ) && $TARGET_ARCH != x86_64 ]]; then
    warn "WIM-based Windows PXE setup is x86_64 only; switching the target architecture to x86_64."
    TARGET_ARCH=x86_64
  fi
  ( set_distro ) || { warn "That combination is not available"; return 0; }
  set_distro
  ok "Target: $P_LABEL / $TARGET_ARCH (client RAM about $CLIENT_RAM_GB GB)"
}

choose_mode() {
  local choice
  echo "How is the PC connected?"
  select choice in \
    "auto    Detect" \
    "proxy   Same Wi-Fi/router network (router keeps handing out addresses)" \
    "direct  Ethernet cable straight from this device to the PC" \
    "usb     Android USB RNDIS link (ADB and the current USB mode pause while serving)"; do
    case "$REPLY" in
      1) DHCP_MODE=auto; break ;;
      2) DHCP_MODE=proxy; break ;;
      3) DHCP_MODE=direct; break ;;
      4) DHCP_MODE=usb; break ;;
      *) warn "Enter 1, 2, 3, or 4" ;;
    esac
  done
  ok "Network mode: $DHCP_MODE"
}

interactive() {
  banner
  if [[ -z $(attest_fpr) ]]; then
    printf '%sFirst time here? Choose 1: the guided setup does everything for you.%s\n\n' "$C_YELLOW" "$C_RESET"
  fi
  local options=(
    "GUIDED SETUP: walk me through everything (start here)"
    "GO: fix small problems, then start the server"
    "Status: is everything ready?"
    "Heal: find and fix problems"
    "Start the network boot server"
    "Set up cloud backups (Google One / Terabox)"
    "Back up the working folder now"
    "Restore the working folder from a backup"
    "Pre-flight check"
    "Install dependencies"
    "Create attestation identity"
    "Self-sign this script"
    "Refresh certificate pins from CT"
    "Build iPXE from source"
    "Import iPXE built elsewhere"
    "Download and verify the ISO"
    "Windows: download or verify an official ISO"
    "Extract boot files"
    "Configure (sign boot files, write dnsmasq)"
    "Write signed attestation report"
    "Change target"
    "Change network mode"
    "Show fingerprints for external comparison"
    "Verify latest attestation report"
    "Show HTTP log (last 50 lines)"
    "Clean up"
    "Verify this script against GitHub"
    "Help"
    "Quit"
  )
  local choice dir
  PS3="Choose a number: "
  select choice in "${options[@]}"; do
    case "$choice" in
      GUIDED*)                      guided ;;
      "GO:"*)                       run_step go_cmd ;;
      "Status:"*)                   status || true ;;
      "Heal:"*)                     run_step heal ;;
      "Start the network boot server") run_step start_prepared_server ;;
      "Set up cloud backups"*)      offsite_wizard ;;
      "Back up the working"*)       run_step backup_create manual ;;
      "Restore the working"*)       backup_list; read -r -p "Archive to restore: " dir; run_step restore "$dir" ;;
      "Pre-flight check")           run_step check ;;
      "Install dependencies")       run_step deps ;;
      "Create attestation"*)        run_step attest_init ;;
      "Self-sign"*)                 run_step self_sign ;;
      "Refresh certificate"*)       run_step pins_refresh ;;
      "Build iPXE"*)                run_step build_ipxe ;;
      "Import iPXE"*)               read -r -p "Directory holding the iPXE binaries: " dir; run_step import_ipxe "$dir" ;;
      "Download and verify"*)       run_step fetch ;;
      "Windows: download"*)         DISTRO=windows; TARGET_ARCH=x86_64; set_distro; save_profile; run_step fetch ;;
      "Extract boot files")         run_step extract ;;
      "Configure"*)                 run_step configure ;;
      "Write signed"*)              run_step attest_report ;;
      "Change target")              choose_target ;;
      "Change network mode")        choose_mode ;;
      "Show fingerprints"*)         show_fingerprints ;;
      "Verify latest"*)             run_step verify_attest ;;
      "Show HTTP log"*)             tail -n 50 "$HTTP_LOG" 2>/dev/null || warn "No log yet" ;;
      "Clean up")                   run_step clean ;;
      "Verify this script"*)        run_step verify_upstream ;;
      "Help")                       usage; echo ;;
      "Quit")                       break ;;
      *)                            warn "Enter a number from 1 to ${#options[@]}" ;;
    esac
    PS3="Choose a number: "
  done
  ok "Goodbye"
}

# =============================================================================
# Help
# =============================================================================
usage() {
  cat <<EOF
netboot-android.sh $SCRIPT_VERSION
Verified PXE boot of Linux ISOs and WIM-based Windows Setup media from Android or Linux.

START HERE
  $0                         Open the easy screen. Choose guided setup the first time.
  $0 guide                   Walk through setup one step at a time.
  $0 go                      After setup, check everything and start serving the saved choice.
  $0 status                  What is ready, and what needs attention.
  $0 shortcut                Make a one-tap "Boot-a-PC" button (Termux:Widget).

USAGE
  $0 [--distro NAME] [--arch ARCH] [--mode MODE] [--iface IF] [--iso PATH] [--sha256 HEX] [--windows-language NAME|CODE] COMMAND [args]
  $0 -h | --help
  $0                         (no arguments: the easy screen for your situation)
  $0 --yes COMMAND           (accept suggested answers; never trusts a changed script)

FIRST RUN, IN ORDER
  check, deps, attest-init, self-sign, pins refresh, build-ipxe (or import-ipxe),
  fetch, extract, configure, attest, serve. The guide runs these steps for you.

COMMANDS
  go                    Heal, check, and serve your saved, verified choice
  serve-http            Serve Windows over UEFI HTTP Boot without root, DHCP, or TFTP
  status                One-screen health report: what is ready, what needs attention
  heal                  Fix safe problems automatically (stale locks, leftovers, address change)
  doctor                Same report as status, with the exact fix command for each problem
  verify [deep]         Re-check served files now (deep = full re-hash of everything)
  easy                  The zero-argument screen (same as running with no arguments)
  menu                  Full menu of every step
  shortcut              Create the one-tap Termux:Widget "Boot-a-PC" shortcut
  guide [--redo]        Guided setup; completed steps are skipped unless you use --redo
  ui, interactive       Menu of every step (no arguments does this too)
  backup-setup          Guided setup of Google One / Terabox cloud backups
  check                 Pre-flight: root, tools, ports 67/69/4011/$HTTP_PORT, storage,
                        network, pins, attestation, artifacts
  deps                  Install packages (Termux pkg, apt, dnf, pacman, or apk)
  attest-init           Create the local attestation key and boot code-signing CA
  self-sign             Record and sign this script's SHA-256
  fingerprints          Print values to compare against copies on another device
  release-stamp TIME    Stamp the planned upload time (UTC, e.g. 2026-10-09T18:00:00Z)
                        into this script and print its release code
  verify-upstream       Fetch this script from GitHub (pinned TLS) and prove the local
                        copy is byte-identical to the one committed at RELEASE_TIME
  pins refresh [HOST..] Validate each host against Certificate Transparency and
                        update pins. A served key missing from CT is reported as
                        interception and the old pins are kept.
  pins show             List pins in use
  build-ipxe            Build iPXE at IPXE_COMMIT with the boot CA and a
                        verify-first script embedded
  import-ipxe DIR       Use iPXE binaries built on another machine
  shim-fetch            Ubuntu only: get Ubuntu's own signed boot files (shim + grub). No building,
                        works with Secure Boot on or off (UEFI PCs). Use with --shim or BOOT_LOADER=shim
  usb-boot [stop|check] No network at all: the phone shows the verified ISO to a PC as a read-only USB drive
                        (rooted phone with USB mass-storage support; plug the phone into the PC and boot from USB)
  usb-netboot stop    Restore the previous Android USB function after an interrupted RNDIS session
  ipxe-phone            Build the x86_64 loader ON THIS PHONE (sets up a small compiler first)
  proot-build           Inside a proot Linux on the phone: build the loader for your Termux install
  xbuild-setup          Only set up that on-phone compiler (Debian via proot-distro)
  ipxe-cloud            Build the loader on GitHub instead (WEAKER trust; asks first)
  ipxe-request          Print what to paste into the GitHub build page
  ipxe-fetch [new]      Download, verify, pin, and install the GitHub-built loader (new = replace the pinned one)
  fetch                 Download a Linux ISO and verify its vendor signature/checksum
                        Windows: get current Windows 11 x64 from Microsoft or verify a local ISO
  windows-download      Select Windows; download or verify the current Windows 11 x64 ISO
  extract               Pull kernel, initrd, root image (and microcode) from the ISO
  configure             Sign boot files, write boot.ipxe, dnsmasq.conf, and the manifest
  attest                Write a signed attestation report (also served to clients)
  verify-attest [FILE]  Check a report's signature and re-hash every listed file
  backup                Archive the working folder (SHA-256 sidecar) into $BACKUP_DIR
  terabox-install       Build the unofficial Terabox CLI (fcr--/tbc, pinned) for offsite backups
  backup-list           List backups, newest first
  backup-auto on|off    Make backups automatic before serve and clean (off is the default); when on it
                        skips itself if nothing changed. --backup asks for one on a single run
  restore ARCHIVE       Verify a backup, save the current state, then restore it
                        (add --dry-run to only list what would be replaced)
  serve                 Check file integrity, then start HTTP + dnsmasq (DHCP/TFTP) as root
  serve-http            Rootless Windows UEFI HTTP Boot; router/firmware must supply the HTTP URI
                        Automatic backup is off by default; turn it on with backup-auto on
  logs                  Follow the HTTP access log
  selinux {status|permissive|enforcing}
                        Android only. Permissive lowers device security.
  clean                 Stop servers and remove generated files (keeps ISOs, keys, pins)
                        Automatic backup is off by default; turn it on with backup-auto on
  all                   deps, attest-init, self-sign, pins refresh, build-ipxe, fetch,
                        extract, configure, attest, serve

OPTIONS
  --distro NAME   ubuntu (default), ubuntu24, debian, fedora, arch, systemrescue, parrot, windows (win11 alias)
  --arch ARCH     x86_64 (default) or arm64: the CPU of the PC that boots, not this device
  --ipxe          Explicitly use the custom iPXE loader (required for Windows HTTP Boot)
  --iso PATH      Optional source ISO path; filename can be anything. Current Windows 11
                  files are matched against Microsoft's published language hashes.
  --sha256 HEX    Explicit Windows SHA-256 from a trusted independent source (64 hex).
                  Use this for older Windows releases not listed on Microsoft's current page.
  --windows-language NAME|CODE
                  Select a Microsoft language without an interactive prompt (for example,
                  English or en-us). Interactive downloads ask; no language is assumed.
  WINDOWS_LANG   Same as --windows-language; useful with --yes or automation.
                  Windows ISO bytes are re-hashed before use and before HTTP listens.
  --mode MODE     auto, proxy, direct, or usb (Android USB RNDIS gadget; interrupts ADB/USB mode)
  --iface IF      Network interface (default: detected)

RECOVERY AND STATE
  USB network settings persist in the local profile. Before changing host USB, address,
  route, or Wi-Fi state, the script syncs a private undo journal. Ctrl+C, TERM, and HUP
  attempt immediate rollback; after a forced kill or power loss, the next locked command
  replays the journal. Run '$0 heal' explicitly to inspect and retry recovery.

TARGETS
  ubuntu        Ubuntu 26.04.1 desktop       x86_64, arm64   client RAM ~10 GB (arm64 ~7)
  ubuntu24      Ubuntu 24.04.5.1 desktop     x86_64          client RAM ~10 GB
  debian        Debian 13.7 live standard    x86_64          client RAM ~4 GB
  fedora        Fedora Workstation 44 live   x86_64          client RAM ~6 GB
  arch          Arch Linux latest            x86_64          client RAM ~4 GB
  systemrescue  SystemRescue 13.02           x86_64          client RAM ~4 GB
  windows       Windows Setup (WIM-based PXE) x86_64           Current Windows 11 hashes from Microsoft; older releases need a trusted pin
  parrot        Parrot Security 7.4          x86_64, arm64   client RAM ~12 GB

WINDOWS ISO SAFETY AND LIMITS
  The PXE installer supports x86_64 WIM-based media containing boot/BCD,
  boot/boot.sdi, and sources/boot.wim. It does not guarantee every Windows
  release, custom ISO, or PC will work. Current Windows 11 x64 uses Microsoft's
  language-specific SHA-256 table, fetched over Certificate-Transparency-pinned
  HTTPS. If Microsoft's direct-link service refuses the request, download from
  the official page and pass --iso PATH; the script checks the file against that
  page. The checksum page is not a digitally signed manifest.
  For older releases, use --sha256 with a value from an independent trusted
  Microsoft source. A hash match proves only that bytes match the published value.
  Microsoft pins and explicitly supplied older-release hashes are saved in
  locally GPG-signed records with their source clearly labeled. It re-hashes
  the ISO before use and before HTTP listens. Invalid records are never trusted.
  Windows Setup can start from the PXE boot files, but installation needs a
  separate source; the streamed ISO URL is not an automatic install source.
  For other bootable Windows ISOs, usb-boot may work if the phone and PC support it.

NETWORK AND SECURITY NOTES
  serve starts local DHCP/PXE, TFTP, and HTTP services. They have no password
  and use unencrypted transfers. Use a private network you trust; never expose
  these ports to the public internet. Proxy is for a normal router network.
  Direct mode must be the only DHCP server on a direct or isolated link.
  Windows and most custom iPXE routes need Secure Boot off. Ubuntu has its own
  signed route on supported PCs. Follow the on-screen instructions.
  A matching hash, local signatures, and this script's checks cannot prove
  every downloaded file or source is harmless. Review and trust the script,
  ISO, hash source, and package repositories before use.

ENVIRONMENT VARIABLES
  NETBOOT_HOME          Working directory                         (default: auto-selected from writable host data storage with the most free space)
  EXTRA_ISO_DIRS        Additional local folders to search, separated by colons
  IFACE                 Network interface                         (default: detected)
  NET                   Network address override                  (default: detected)
  HTTP_PORT             HTTP port                                 (default: 8000)
  DHCP_MODE             auto | proxy | direct | usb               (default: auto)
  DIRECT_CIDR           Address used in direct mode               (default: 10.42.0.1/24)
  USB_NET_IFACE         USB RNDIS network interface                (default: usb0)
  USB_NET_CIDR          USB link address and DHCP subnet            (default: 192.168.42.1/24)
  USB_GADGET_VID/PID    USB vendor/product IDs; Android IDs are detected when available
  ISO_URL               Override the ISO URL; Windows bytes still need a trusted SHA-256
  ISO_SHA256            Explicit Windows SHA-256 from a trusted independent source
  WINDOWS_LANG          Microsoft language name/code for non-interactive downloads
  SUMS_URL, SUMS_SIG_URL, ISO_SIG_URL
                        Override verification sources
  KEY_FPR               Override the vendor signing key fingerprint
  BOOT_ARGS             Replace kernel arguments. Placeholders: @BASE@ @ROOTFS@ @BASEDIR@ @ISO@
  VERIFIED_BOOT         1 (default): signed boot chain. 0: unsigned (stock iPXE)
  DEEP_VERIFY           auto (default): small files fully hashed, big ones by signed fingerprint,
                        then a low-priority full re-hash runs while serving. 1/full: re-hash
                        everything first. 0: hash only files under 512 MB
  INCLUDE_UCODE         1 (default): load CPU microcode for Arch and SystemRescue
  IPXE_COMMIT           iPXE commit to build                      (default: $DEFAULT_IPXE_COMMIT)
  IPXE_CROSS            Cross-compiler prefix, e.g. x86_64-linux-gnu-
  IPXE_CC               Compiler (default: gcc if present, else clang)
  TRUST_CA              CA certificate when building iPXE on another machine
  FALLBACK_SERVER       Server IP baked into iPXE if DHCP gives none
  MIN_FREE_MB           Storage required by check                 (default: per target)
  CT_BOOTSTRAP=1        Reach the CT API without a pin, once, if its pins expired
  ALLOW_UNPINNED=1      Fetch transport-trusted content without a pin (not recommended)
  ALLOW_UNVERIFIED=1    Accept an ISO with no verified signature (ignored for Windows)
  IPXE_ALLOW_UNATTESTED=1
                        Accept a cloud-built iPXE loader without valid provenance (not recommended)
  ACCEPT_SCRIPT_CHANGE=1  Run even though the script changed since self-sign
  AUTO_BACKUP           0 (default): backups only when you ask. 1: also back up before serve and clean (only if something changed)
  BACKUP_DIR            Where backups go                          (default: ~/netboot-backups)
  BACKUP_KEEP           Newest backups kept                       (default: 5)
  BACKUP_DL             1: include downloads/ (ISOs) in backups   (default: 0)
  BACKUP_UPLOAD_CMD     Offsite hook, run as: CMD FILE.gpg after each backup
  BACKUP_GPG_PASSFILE   Passphrase file; the archive is AES256-encrypted before upload
  TERABOX_COOKIE_FILE   File with your Terabox ndus cookie (or export TERABOX_COOKIE)
  TERABOX_DIR           Remote Terabox folder                     (default: /netboot-backups)
  GDRIVE_REMOTE         rclone Drive remote:folder for Google One storage (needs rclone)
  UPSTREAM_REPO         Repo for verify-upstream    (default: $DEFAULT_UPSTREAM_REPO)
  UPSTREAM_BRANCH       Branch for verify-upstream                (default: main)
  EXPECT_CODE           Release code you recorded; verify-upstream must match it

BUILDING iPXE FOR A DIFFERENT CPU
  Most phones are arm64 and most PCs are x86_64, so the phone usually cannot build
  the PC's iPXE natively. Copy $ATTEST/ca.crt and this script to any x86_64 Linux
  machine, then run:
    TRUST_CA=ca.crt FALLBACK_SERVER=<phone IP> ./netboot-android.sh --arch x86_64 build-ipxe
  Copy $TFTP/ipxe.efi and undionly.kpxe back to the phone and run:
    ./netboot-android.sh import-ipxe DIR

HOST AND CLIENT COMPATIBILITY
  Full PXE with DHCP/TFTP requires Linux privileges or rooted Android/Termux.
  Stock Android/Termux can serve Windows over HTTP without root only when the
  router or UEFI firmware supports a configurable HTTP Boot URI; the script
  does not and cannot replace DHCP/TFTP on stock Android. Windows clients must
  be x86_64 UEFI. iPXE's signed second stage verifies boot files, but the
  initial EFI loader is trusted by the router/firmware, not by this script.
  No script can add network-boot support to firmware, router, or kernel
  hardware that does not provide it. Native Windows and macOS are not hosts.
  The storage root is selected from writable host data directories; each
  distro/architecture gets its own ISO and state filenames. Windows ISO lookup
  can scan common download directories and adopts a file only when its full
  SHA-256 matches the supplied trusted pin.

EXAMPLES
  $0 --distro debian all                       Full verified setup for Debian live
  $0 pins refresh                              Re-validate pins against CT
  $0 --mode direct --iface eth0 serve          Cable from a USB Ethernet adapter to the PC
  $0 --distro windows --mode proxy serve-http  Rootless HTTP Boot on a LAN with router UEFI HTTP Boot support
  $0 --mode usb --distro windows serve         Android RNDIS bridge; UEFI must support USB network boot
  $0 --distro parrot --arch arm64 fetch        Download and verify Parrot for an ARM64 PC
  $0 --distro windows --sha256 TRUSTED_64_HEX_DIGEST fetch
  $0 --distro windows --iso "/path/to/any-named-Windows.iso" --sha256 TRUSTED_64_HEX_DIGEST all
  $0 verify-attest                             Prove nothing changed since the last report
  $0 fingerprints                              Values to compare on another device
EOF
}

# =============================================================================
# Argument parsing and dispatch
# =============================================================================
parse_args() {
  while (( $# )); do
    case "$1" in
      -h|--help)  usage; exit 0 ;;
      --dry-run)  DRY_RUN=1 ;;
      -y|--yes)   ASSUME_YES=1 ;;
      --no-backup) AUTO_BACKUP=0 ;;
      --redo)      GUIDE_REDO=1 ;;
      --backup)    AUTO_BACKUP=1 ;;
      --ipxe)      BOOT_LOADER=ipxe; BOOT_LOADER_AUTO=0; CLI_SET+=" BOOT_LOADER" ;;
      --shim|--secure-boot) BOOT_LOADER=shim; BOOT_LOADER_AUTO=0; CLI_SET+=" BOOT_LOADER" ;;
      --iso)      [[ $# -ge 2 ]] || die "--iso requires a path"; ISO_FILE="$2"; shift ;;
      --iso=*)    ISO_FILE="${1#*=}" ;;
      --sha256)   [[ $# -ge 2 ]] || die "--sha256 requires a 64-character SHA-256 digest"; U_ISO_SHA256="$2"; shift ;;
      --sha256=*) U_ISO_SHA256="${1#*=}" ;;
      --windows-language) [[ $# -ge 2 ]] || die "--windows-language requires a Microsoft language name or code"; WINDOWS_LANG="$2"; shift ;;
      --windows-language=*) WINDOWS_LANG="${1#*=}" ;;
      --distro)   [[ $# -ge 2 ]] || die "--distro requires a value"; DISTRO="$2"; CLI_SET+=" DISTRO"; shift ;;
      --distro=*) DISTRO="${1#*=}"; CLI_SET+=" DISTRO" ;;
      --arch)     [[ $# -ge 2 ]] || die "--arch requires a value"; TARGET_ARCH="$2"; CLI_SET+=" TARGET_ARCH"; shift ;;
      --arch=*)   TARGET_ARCH="${1#*=}"; CLI_SET+=" TARGET_ARCH" ;;
      --mode)     [[ $# -ge 2 ]] || die "--mode requires a value"; DHCP_MODE="$2"; CLI_SET+=" DHCP_MODE"; shift ;;
      --mode=*)   DHCP_MODE="${1#*=}"; CLI_SET+=" DHCP_MODE" ;;
      --iface)    [[ $# -ge 2 ]] || die "--iface requires a value"; IFACE="$2"; CLI_SET+=" IFACE"; shift ;;
      --iface=*)  IFACE="${1#*=}"; CLI_SET+=" IFACE" ;;
      -*)         die "Unknown option: $1 (try --help)" ;;
      *)          if [[ -z $COMMAND ]]; then COMMAND="$1"; else POSITIONAL+=("$1"); fi ;;
    esac
    shift
  done
}

if [[ ${NETBOOT_SOURCE_ONLY:-0} == 1 ]]; then return 0; fi   # lets tests source the functions
parse_args "$@"
COMMAND="${COMMAND:-ui}"
load_profile || true
set_distro
case "$COMMAND" in
  help|fingerprints|release-stamp|verify-upstream) ;;
  *) guard_root; log_rotate ;;
esac
case "$COMMAND" in
  deps|attest-init|self-sign|pins|build-ipxe|ipxe-phone|shim-fetch|xbuild-setup|import-ipxe|proot-build|fetch|windows-download|extract|configure|attest|serve|serve-http|usb-boot|usb-netboot|clean|backup|restore|terabox-install|all)
    acquire_lock ;;
esac
case "$COMMAND" in
  deps|attest-init|self-sign|pins|build-ipxe|ipxe-phone|shim-fetch|xbuild-setup|import-ipxe|proot-build|fetch|windows-download|extract|configure|attest|serve|serve-http|usb-boot|usb-netboot|clean|backup|restore|terabox-install|all)
    journal_replay || die "$E_ENV" "Earlier host changes remain unrecovered. Run '$0 heal' before continuing." ;;
esac

case "$COMMAND" in
  help|attest-init|self-sign|fingerprints|deps|release-stamp|verify-upstream|status|doctor|shortcut) ;;
  ui|easy|guide|guided|go) self_check_soft ;;
  *) self_check ;;
esac

case "$COMMAND" in
  ui|easy)       easy_home ;;
  menu|interactive) interactive ;;
  shortcut)      shortcut_cmd ;;
  guide|guided)   guided ;;
  go)             acquire_lock; go_cmd ;;
  status)         status || exit 1 ;;
  doctor)         doctor || exit 1 ;;
  heal)           acquire_lock; heal || exit 1 ;;
  verify)         resolve_network; load_layout; if [[ ${POSITIONAL[0]:-} == deep ]]; then DEEP_VERIFY=1; fi; verify_manifest ;;
  backup-setup)   offsite_wizard ;;
  help)           usage ;;
  check)          check ;;
  deps)           deps ;;
  attest-init)    attest_init ;;
  self-sign)      self_sign ;;
  fingerprints)   show_fingerprints ;;
  release-stamp)  release_stamp "${POSITIONAL[0]:-}" ;;
  verify-upstream) verify_upstream ;;
  pins)
    case "${POSITIONAL[0]:-show}" in
      refresh)
        if (( ${#POSITIONAL[@]} > 1 )); then pins_refresh "${POSITIONAL[@]:1}"; else pins_refresh; fi ;;
      show) pins_show ;;
      *) die "Usage: $0 pins {refresh [HOST...]|show}" ;;
    esac ;;
  build-ipxe)     build_ipxe ;;
  import-ipxe)    import_ipxe "${POSITIONAL[0]:-}" ;;
  ipxe-phone)     ipxe_phone ;;
  shim-fetch)     shim_fetch ;;
  usb-boot)       usb_boot "${POSITIONAL[0]:-start}" ;;
  usb-netboot)    usb_netboot "${POSITIONAL[0]:-stop}" ;;
  proot-build)    proot_build_flow ;;
  xbuild-setup)   xbox_setup ;;
  ipxe-request)   ipxe_request ;;
  ipxe-fetch)     ipxe_fetch "${POSITIONAL[0]:-}" ;;
  ipxe-cloud)     ipxe_cloud ;;
  fetch)          fetch ;;
  windows-download)
    DISTRO=windows; TARGET_ARCH=x86_64; set_distro; save_profile; fetch ;;
  extract)        extract ;;
  configure)      configure ;;
  attest)         resolve_network; attest_report ;;
  verify-attest)  verify_attest "${POSITIONAL[0]:-}" ;;
  backup)         backup_create manual ;;
  backup-list)    backup_list ;;
  backup-auto)    backup_auto_cmd "${POSITIONAL[0]:-}" ;;
  terabox-install) terabox_install ;;
  restore)        restore "${POSITIONAL[0]:-}" ;;
  serve)          serve ;;
  serve-http)     serve_http_only ;;
  logs)           logs ;;
  selinux)        selinux_ctl "${POSITIONAL[0]:-status}" ;;
  clean)          clean ;;
  all)
    run_all ;;
  *)
    known_cmds="go status heal doctor guide easy menu check deps fetch windows-download extract configure serve usb-boot usb-netboot backup restore shortcut verify clean logs"
    sugg=$( { compgen -W "$known_cmds" -- "${COMMAND:0:2}" || compgen -W "$known_cmds" -- "${COMMAND:0:1}" || true; } | tr '\n' ' ')
    err "Unknown command: $COMMAND"
    say "Did you mean: ${sugg:-go, status, heal, guide}"
    say "Start here: run  $0  with no arguments, and press Enter."
    exit "$E_USAGE" ;;
esac
