#!/bin/bash
################################################################################
# shanios-deploy.sh - Production Blue/Green Btrfs Deployment System
#
# Usage: ./shanios-deploy.sh [OPTIONS]
#
# Options:
#   -h, --help              Show help
#   -r, --rollback          From the newer system: make the previous one the default again (nothing
#                           deleted). From the older one (after a fallback): repair the other slot from its backup.
#   -c, --cleanup           Manual cleanup (backups, downloads)
#   -o, --optimize          Run manual deduplication (maintenance only; bees handles continuous dedup)
#   -t, --channel <chan>    Update channel: latest|stable (default: stable)
#   -f, --force             Deploy even if version matches or boot mismatch
#   --download-only         Fetch and verify the update image, then exit without deploying
#   -d, --dry-run           Simulate without changes
#   -v, --verbose           Detailed output
#   --skip-self-update      Skip script auto-update
################################################################################

set -Eeuo pipefail
IFS=$'\n\t'

# ── Centralized Config Loader ────────────────────────────────────
# Parses INI config: /etc/shani/shani.conf (system-wide) +
# ~/.config/shani/shani.conf (user override).
# Variables referenced as ${section_key:-${DEFAULT_section_key}}.
_load_ini_config() {
    local conf_file="$1" section="" line key value
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue
        if [[ "$line" =~ ^\[([a-zA-Z0-9_]+)\][[:space:]]*$ ]]; then
            section="${BASH_REMATCH[1]}"
            continue
        fi
        if [[ "$line" =~ ^[[:space:]]*([a-zA-Z0-9_]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
            key="${BASH_REMATCH[1]}"
            value="${BASH_REMATCH[2]}"
            value="${value%"${value##*[![:space:]]}"}"
            value="${value#"${value%%[![:space:]]*}"}"
            [[ -z "$section" ]] && continue
            printf -v "${section}_${key}" '%s' "$value"
        fi
    done < "$conf_file"
}

DEFAULT_deploy_channel="stable"
DEFAULT_deploy_download_dir="/data/downloads"
DEFAULT_deploy_mount_dir="/mnt"
DEFAULT_deploy_esp_path="/boot/efi"
DEFAULT_deploy_r2_base_url="https://downloads.shani.dev"
DEFAULT_deploy_max_download_attempts="5"
DEFAULT_deploy_extraction_timeout="1800"
DEFAULT_deploy_min_free_space_mb="10240"
DEFAULT_deploy_min_file_size="10485760"
DEFAULT_deploy_log_file="/var/log/shanios-deploy.log"
DEFAULT_deploy_lock_file="/run/shanios-deploy.lock"
DEFAULT_deploy_reboot_needed="/run/shanios/reboot-needed"
DEFAULT_deploy_channel_file="/etc/shani-channel"
DEFAULT_deploy_license_file="/etc/shani-license"
DEFAULT_deploy_pending="/data/deployment_pending"
DEFAULT_deploy_boot_failure="/data/boot_failure"
DEFAULT_deploy_boot_hard_failure="/data/boot_hard_failure"
DEFAULT_deploy_auto_rollback_done="/data/auto_rollback_done"
# Read paths only — the WRITES below still use the literal /data/current-slot
# and /data/previous-slot; never change one without the other. Same defaults
# as the literals, and the same paths check-boot-failure.sh already reads.
DEFAULT_deploy_current_slot="/data/current-slot"
DEFAULT_deploy_prev_slot="/data/previous-slot"
DEFAULT_deploy_genefi_script="/usr/local/bin/gen-efi"
DEFAULT_deploy_genefi_script_url="https://raw.githubusercontent.com/shani8dev/shani-deploy/refs/heads/main/scripts/gen-efi.sh"
DEFAULT_deploy_home_snapshot="yes"
DEFAULT_deploy_home_snapshot_keep="2"
DEFAULT_deploy_snapshot_home_script="/usr/local/bin/shani-snapshot-home"

DEFAULT_deploy_gpg_key_id="7B927BFFD4A9EAAA8B666B77DE217F3DA8014792"
DEFAULT_deploy_rootlabel="shani_root"
DEFAULT_deploy_max_inhibit_depth="2"

# Load system-wide config
if [[ -f /etc/shani/shani.conf ]]; then
    _load_ini_config /etc/shani/shani.conf
fi

# Load user override
if [[ -f "${XDG_CONFIG_HOME:-${HOME:-}/.config}/shani/shani.conf" ]]; then
    _load_ini_config "${XDG_CONFIG_HOME:-${HOME:-}/.config}/shani/shani.conf"
fi

# Validate the config values that become a mount target, a chroot-executed file,
# a device-mapper name, or an operand in bash arithmetic. The parser accepts any
# value -- printf -v '%s' does not expand it, so there is no injection -- but
# nothing downstream checked one: ESP and MOUNT_DIR reach mount/umount,
# GENEFI_SCRIPT is handed to `chroot` to be run as root, ROOTLABEL is
# interpolated into /dev/disk/by-label/<label> and into /dev/mapper/<label> for
# cryptsetup, and the five thresholds land in $(( )) / (( )) where a
# non-numeric value is an arithmetic error rather than a diagnosis of the typo.
#
# A bad value falls back to the default (or the floor) and says so on stderr.
# It must run before the readonly block below, which is why it is a call here
# and not a check folded into the assignments. Deliberately no key allowlist:
# the shipped sample documents 34 keys while the scripts read 38, so an
# allowlist built from it would silently drop keys that are live today.
#
# This is robustness, not a privilege boundary. Every privileged invocation
# reads a root-owned config -- sudo sets HOME=/root, a system service has no
# HOME, pkexec sanitises the environment -- so a user's own ~/.config copy is
# never read, and only a root-written /etc/shani/shani.conf can produce a bad
# value. (Measured, not assumed: see AGENTS.md.)
_vc_bad_path() { # $1=value var  $2=default var  $3=label
    local val="${!1}" why=""
    [[ -n "$val" ]] || return 0
    if [[ "$val" != /* ]]; then
        why="${3}='${val}' is not an absolute path"
    elif [[ "$val" == "/" ]]; then
        why="${3}=/ is not a usable path"
    elif [[ "$val" == *..* ]]; then
        why="${3}='${val}' contains '..'"
    fi
    [[ -n "$why" ]] || return 0
    echo "$(date "+%Y-%m-%d %H:%M:%S") [DEPLOY][WARN] shani.conf: ${why}; using ${!2}" >&2
    printf -v "$1" '%s' "${!2}"
}

_vc_num() { # $1=value var  $2=default var  $3=label  $4=floor
    local val="${!1}"
    [[ -n "$val" ]] || return 0
    if [[ ! "$val" =~ ^[0-9]+$ ]]; then
        echo "$(date "+%Y-%m-%d %H:%M:%S") [DEPLOY][WARN] shani.conf: ${3}='${val}' is not a non-negative integer; using ${!2}" >&2
        printf -v "$1" '%s' "${!2}"
        return 0
    fi
    if (( val < $4 )); then
        echo "$(date "+%Y-%m-%d %H:%M:%S") [DEPLOY][WARN] shani.conf: ${3}=${val} is below the floor of ${4}; using ${4}" >&2
        printf -v "$1" '%s' "$4"
    fi
}

_vc_bool() { # $1=value var  $2=default var  $3=label
    local val="${!1}"
    [[ -n "$val" ]] || return 0
    case "$val" in
        yes|no) return 0 ;;
    esac
    echo "$(date "+%Y-%m-%d %H:%M:%S") [DEPLOY][WARN] shani.conf: ${3}='${val}' is not yes|no; using ${!2}" >&2
    printf -v "$1" '%s' "${!2}"
}

_validate_config() {
    # mount/umount targets and the script chroot(8) executes as root. /efi and a
    # trailing slash are deliberately still accepted: /efi is a real ESP on this
    # image, so a rule that rejected it would break a working machine.
    _vc_bad_path ESP             DEFAULT_deploy_esp_path    esp_path
    _vc_bad_path MOUNT_DIR       DEFAULT_deploy_mount_dir   mount_dir
    _vc_bad_path GENEFI_SCRIPT   DEFAULT_deploy_genefi_script genefi_script
    _vc_bad_path SNAPSHOT_HOME_SCRIPT DEFAULT_deploy_snapshot_home_script snapshot_home_script
    if [[ -n "${ROOTLABEL:-}" && ! "$ROOTLABEL" =~ ^[A-Za-z0-9_-]+$ ]]; then
        echo "$(date "+%Y-%m-%d %H:%M:%S") [DEPLOY][WARN] shani.conf: rootlabel='${ROOTLABEL}' is not a plain device-mapper name; using ${DEFAULT_deploy_rootlabel}" >&2
        ROOTLABEL="$DEFAULT_deploy_rootlabel"
    fi
    # Floors, not the defaults: a deliberate 0 is a legitimate choice for
    # max_inhibit_depth and min_free_space_mb, but a negative or non-numeric
    # value is a typo and must not reach arithmetic.
    _vc_num MAX_INHIBIT_DEPTH      DEFAULT_deploy_max_inhibit_depth     max_inhibit_depth      0
    _vc_num MAX_DOWNLOAD_ATTEMPTS  DEFAULT_deploy_max_download_attempts max_download_attempts  1
    _vc_num EXTRACTION_TIMEOUT     DEFAULT_deploy_extraction_timeout    extraction_timeout     60
    _vc_num MIN_FREE_SPACE_MB      DEFAULT_deploy_min_free_space_mb     min_free_space_mb      0
    _vc_num MIN_FILE_SIZE          DEFAULT_deploy_min_file_size         min_file_size          1
    _vc_num HOME_SNAPSHOT_KEEP     DEFAULT_deploy_home_snapshot_keep    home_snapshot_keep     0
    _vc_bool HOME_SNAPSHOT         DEFAULT_deploy_home_snapshot         home_snapshot
}

# Resolve config variables with DEFAULT_ fallbacks
DEPLOY_CHANNEL="${deploy_channel:-${DEFAULT_deploy_channel}}"
DOWNLOAD_DIR="${deploy_download_dir:-${DEFAULT_deploy_download_dir}}"
MOUNT_DIR="${deploy_mount_dir:-${DEFAULT_deploy_mount_dir}}"
ESP="${deploy_esp_path:-${DEFAULT_deploy_esp_path}}"
R2_BASE_URL="${deploy_r2_base_url:-${DEFAULT_deploy_r2_base_url}}"
MAX_DOWNLOAD_ATTEMPTS="${deploy_max_download_attempts:-${DEFAULT_deploy_max_download_attempts}}"
EXTRACTION_TIMEOUT="${deploy_extraction_timeout:-${DEFAULT_deploy_extraction_timeout}}"
MIN_FREE_SPACE_MB="${deploy_min_free_space_mb:-${DEFAULT_deploy_min_free_space_mb}}"
MIN_FILE_SIZE="${deploy_min_file_size:-${DEFAULT_deploy_min_file_size}}"
LOG_FILE="${deploy_log_file:-${DEFAULT_deploy_log_file}}"
LOCK_FILE="${deploy_lock_file:-${DEFAULT_deploy_lock_file}}"
REBOOT_NEEDED_FILE="${deploy_reboot_needed:-${DEFAULT_deploy_reboot_needed}}"
CHANNEL_FILE="${deploy_channel_file:-${DEFAULT_deploy_channel_file}}"
LICENSE_FILE="${deploy_license_file:-${DEFAULT_deploy_license_file}}"
DEPLOY_PENDING="${deploy_pending:-${DEFAULT_deploy_pending}}"
BOOT_FAILURE_FILE="${deploy_boot_failure:-${DEFAULT_deploy_boot_failure}}"
BOOT_HARD_FAILURE_FILE="${deploy_boot_hard_failure:-${DEFAULT_deploy_boot_hard_failure}}"
AUTO_ROLLBACK_DONE_FILE="${deploy_auto_rollback_done:-${DEFAULT_deploy_auto_rollback_done}}"
CURRENT_SLOT_FILE="${deploy_current_slot:-${DEFAULT_deploy_current_slot}}"
PREV_SLOT_FILE="${deploy_prev_slot:-${DEFAULT_deploy_prev_slot}}"
GENEFI_SCRIPT="${deploy_genefi_script:-${DEFAULT_deploy_genefi_script}}"
GENEFI_SCRIPT_URL="${deploy_genefi_script_url:-${DEFAULT_deploy_genefi_script_url}}"
GPG_KEY_ID="${deploy_gpg_key_id:-${DEFAULT_deploy_gpg_key_id}}"
ROOTLABEL="${deploy_rootlabel:-${DEFAULT_deploy_rootlabel}}"
MAX_INHIBIT_DEPTH="${deploy_max_inhibit_depth:-${DEFAULT_deploy_max_inhibit_depth}}"
# `--no-home-snapshot` sets HOME_SNAPSHOT after the read-only block, so the
# environment is allowed to win here (AUTO_REBOOT works the same way).
HOME_SNAPSHOT="${HOME_SNAPSHOT:-${deploy_home_snapshot:-${DEFAULT_deploy_home_snapshot}}}"
HOME_SNAPSHOT_KEEP="${HOME_SNAPSHOT_KEEP:-${deploy_home_snapshot_keep:-${DEFAULT_deploy_home_snapshot_keep}}}"
SNAPSHOT_HOME_SCRIPT="${deploy_snapshot_home_script:-${DEFAULT_deploy_snapshot_home_script}}"

# Must run here: after every assignment above, and before the readonly block,
# which would refuse the correction.
_validate_config

declare -a ORIGINAL_ARGS=("$@")
declare DEPLOYMENT_START_TIME
DEPLOYMENT_START_TIME=$(date +%s)
# NOTE: ORIGINAL_ARGS is deliberately NOT exported (bash cannot export
# arrays) and NOT persisted to state (see persist_state): every re-exec path
# (check_root sudo, self_update, inhibit_system) passes the real argv
# explicitly, and the new process rebuilds ORIGINAL_ARGS from "$@" above.
# Persisting it wrote `declare -a ORIGINAL_ARGS=([0]="..." ...)` into the
# state file, which _restore_state's scalar `printf -v` path then mangled
# into element [0] — so the next re-exec received a literal
# `([0]="-t" [1]="latest")` as $1 and died with "Invalid option".
export DEPLOYMENT_START_TIME

#####################################
### State Restoration             ###
#####################################
if [[ -n "${SHANIOS_DEPLOY_STATE_FILE:-}" ]] && [[ -f "$SHANIOS_DEPLOY_STATE_FILE" ]]; then
    # Only trust state files we created ourselves under /run
    if [[ "$SHANIOS_DEPLOY_STATE_FILE" =~ ^/run/shanios_deploy_state\.[A-Za-z0-9]+$ ]]; then
        set +e
        state_content=$(cat "$SHANIOS_DEPLOY_STATE_FILE" 2>/dev/null)
        rm -f "$SHANIOS_DEPLOY_STATE_FILE"

        if [[ -n "$state_content" ]]; then
            _restore_state() {
                local _whitelist="LOCAL_VERSION LOCAL_PROFILE BACKUP_NAME CURRENT_SLOT CANDIDATE_SLOT REMOTE_VERSION REMOTE_PROFILE IMAGE_NAME UPDATE_CHANNEL UPDATE_CHANNEL_SOURCE VERBOSE DRY_RUN SKIP_SELF_UPDATE UPDATE_GENEFI HAS_ARIA2C HAS_WGET HAS_CURL HAS_PV SELF_UPDATE_DONE FORCE_UPDATE DOWNLOAD_ONLY HOME_SNAPSHOT DEPLOYMENT_START_TIME CANDIDATE_MODIFIED LOCK_ACQUIRED _BEES_PAUSE_COUNT _BEES_PAUSED _BEES_SERVICE"
                local _line _var _val
                while IFS= read -r _line; do
                    if [[ $_line =~ ^declare\ -[-a-z]*\ ([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
                        _var="${BASH_REMATCH[1]}"
                        # Capture the value from BASH_REMATCH IMMEDIATELY --
                        # the whitelist check below is itself a [[ =~ ]]
                        # match, which overwrites BASH_REMATCH as a side
                        # effect even though its own pattern has no capture
                        # groups. Reading BASH_REMATCH[2] after that check
                        # (as opposed to before it) always yields an empty
                        # string, silently discarding every restored value.
                        _val="${BASH_REMATCH[2]}"
                        if [[ " $_whitelist " =~ " $_var " ]]; then
                            _val="${_val#\"}" ; _val="${_val%\"}"
                            _val="${_val#\'}" ; _val="${_val%\'}"
                            if [[ "$_val" == "()" ]]; then
                                eval "$_var=()"
                            else
                                printf -v "$_var" '%s' "$_val" 2>/dev/null || true
                            fi
                        fi
                    fi
                done <<< "$state_content"
            }
            _restore_state
        fi
        set -e
    else
        echo "$(date '+%Y-%m-%d %H:%M:%S') [WARNING] Ignoring untrusted state file path: $SHANIOS_DEPLOY_STATE_FILE" >&2
        unset SHANIOS_DEPLOY_STATE_FILE
    fi
fi

#####################################
### Global Configuration          ###
#####################################

readonly OS_NAME="shanios"
readonly ROOTLABEL="${ROOTLABEL}"
readonly ROOT_DEV="/dev/disk/by-label/${ROOTLABEL}"
readonly MIN_FREE_SPACE_MB="${MIN_FREE_SPACE_MB}"
readonly MIN_FILE_SIZE="${MIN_FILE_SIZE}"
readonly GENEFI_SCRIPT="${GENEFI_SCRIPT}"
readonly GENEFI_SCRIPT_URL="${GENEFI_SCRIPT_URL}"
readonly SNAPSHOT_HOME_SCRIPT="${SNAPSHOT_HOME_SCRIPT}"
readonly DEPLOY_PENDING="${DEPLOY_PENDING}"
readonly BOOT_FAILURE_FILE="${BOOT_FAILURE_FILE}"
readonly BOOT_HARD_FAILURE_FILE="${BOOT_HARD_FAILURE_FILE}"
readonly AUTO_ROLLBACK_DONE_FILE="${AUTO_ROLLBACK_DONE_FILE}"
readonly CURRENT_SLOT_FILE="${CURRENT_SLOT_FILE}"
readonly PREV_SLOT_FILE="${PREV_SLOT_FILE}"
# /run is tmpfs — cleared automatically on every reboot, so no manual cleanup needed.
# Written world-readable so the desktop agent (Shani Cassini, as the user) can read it.
readonly REBOOT_NEEDED_FILE="${REBOOT_NEEDED_FILE}"
readonly LOCK_FILE="${LOCK_FILE}"
readonly GPG_KEY_ID="${GPG_KEY_ID}"
readonly LOG_FILE="${LOG_FILE}"
readonly CHANNEL_FILE="${CHANNEL_FILE}"
readonly LICENSE_FILE="${LICENSE_FILE}"
readonly ESP="${ESP}"
readonly R2_BASE_URL="${R2_BASE_URL}"

readonly MAX_INHIBIT_DEPTH="${MAX_INHIBIT_DEPTH}"
readonly MAX_DOWNLOAD_ATTEMPTS="${MAX_DOWNLOAD_ATTEMPTS}"
readonly EXTRACTION_TIMEOUT="${EXTRACTION_TIMEOUT}"

declare -g HAS_ARIA2C=0 HAS_WGET=0 HAS_CURL=0 HAS_PV=0
command -v aria2c &>/dev/null && HAS_ARIA2C=1
command -v wget &>/dev/null && HAS_WGET=1
command -v curl &>/dev/null && HAS_CURL=1
command -v pv &>/dev/null && HAS_PV=1

declare -g LOCAL_VERSION LOCAL_PROFILE
declare -g BACKUP_NAME="${BACKUP_NAME:-}" CURRENT_SLOT="${CURRENT_SLOT:-}" CANDIDATE_SLOT="${CANDIDATE_SLOT:-}"
declare -g REMOTE_VERSION="${REMOTE_VERSION:-}" REMOTE_PROFILE="${REMOTE_PROFILE:-}" IMAGE_NAME="${IMAGE_NAME:-}"
declare -g UPDATE_CHANNEL="${UPDATE_CHANNEL:-}" UPDATE_CHANNEL_SOURCE="${UPDATE_CHANNEL_SOURCE:-}"
# These must not overwrite values restored from state — the re-exec'd process
# needs to inherit DRY_RUN/VERBOSE/etc. exactly as the parent had them.
declare -g DRY_RUN="${DRY_RUN:-no}"
declare -g VERBOSE="${VERBOSE:-no}"
declare -g SKIP_SELF_UPDATE="${SKIP_SELF_UPDATE:-no}"
declare -g SELF_UPDATE_DONE="${SELF_UPDATE_DONE:-}"
declare -g UPDATE_GENEFI="${UPDATE_GENEFI:-no}"
declare -g FORCE_UPDATE="${FORCE_UPDATE:-no}"
declare -g DOWNLOAD_ONLY="${DOWNLOAD_ONLY:-no}"
# A pre-deploy snapshot of /home: "yes" unless the config or
# --no-home-snapshot says otherwise. Declared, not readonly, because the flag
# is parsed in main(); the value is carried across a self-update re-exec
# (persist_state/_whitelist) so a --no-home-snapshot is not lost halfway.
declare -g HOME_SNAPSHOT="${HOME_SNAPSHOT:-yes}"
declare -g HOME_SNAPSHOT_KEEP="${HOME_SNAPSHOT_KEEP:-2}"
declare -g DEPLOYMENT_START_TIME="${DEPLOYMENT_START_TIME:-$(date +%s)}"
declare -g CANDIDATE_MODIFIED="${CANDIDATE_MODIFIED:-no}"
# Auto-reboot: opt-in. The new slot is fully deployed and bootable the
# moment this script finishes — nothing about the deployed state depends on
# rebooting promptly, so by default the reboot is left to the user's own
# convenience. Enable it with AUTO_REBOOT=yes (reboots this many seconds
# after a successful deployment, skipped in --dry-run); override the delay
# with AUTO_REBOOT_DELAY.
declare -g AUTO_REBOOT="${AUTO_REBOOT:-no}"
declare -g AUTO_REBOOT_DELAY="${AUTO_REBOOT_DELAY:-60}"
# Set once acquire_deploy_lock() succeeds; exported so it survives this
# script's self-exec (self_update/inhibit_system/check_root's pkexec
# re-invocation) and tells a re-exec'd instance not to re-flock the same file.
declare -g LOCK_ACQUIRED="${LOCK_ACQUIRED:-}"

# Counter for nested _bees_pause/_bees_resume calls — only stops bees on first
# pause and restores on last resume.
declare -g _BEES_PAUSE_COUNT=0

readonly CHROOT_BIND_DIRS=(/dev /proc /sys /run /tmp)
# CHROOT_STATIC_DIRS are bind-mounted from the live system into the candidate
# slot chroot so gen-efi can access:
#   data  — downloads dir and slot markers live here
#   etc   — /etc/secureboot/keys (MOK signing keys), /etc/vconsole.conf (keymap),
#            and /etc/kernel/install_cmdline_* (generated from live disk state)
#   var   — dracut cache and module state
#   swap  — swap subvolume so gen-efi can compute the resume_offset for the
#            swapfile that already exists on disk (correct: swap is shared state)
# Consequence: gen-efi inside the chroot sees the live /etc, not the new slot's
# /etc. This is intentional for keys and keymap (shared), but means if the new
# slot ships a different fstab or vconsole.conf those changes don't affect the
# UKI cmdline until the next deploy after rebooting into the new slot.
readonly CHROOT_STATIC_DIRS=(data etc var swap)

#####################################
### State Management              ###
#####################################

# STATE_DIR is created after check_root() ensures we are root
STATE_DIR=""

cleanup_state() {
    [[ -n "${STATE_DIR:-}" && -d "${STATE_DIR}" ]] && rm -rf "${STATE_DIR}"
    return 0
}
trap cleanup_state EXIT

persist_state() {
    local state_file
    state_file=$(mktemp /run/shanios_deploy_state.XXXXXX)
    chmod 600 "$state_file"
    {
        declare -p LOCAL_VERSION LOCAL_PROFILE BACKUP_NAME CURRENT_SLOT CANDIDATE_SLOT 2>/dev/null || true
        declare -p REMOTE_VERSION REMOTE_PROFILE IMAGE_NAME UPDATE_CHANNEL UPDATE_CHANNEL_SOURCE 2>/dev/null || true
        declare -p VERBOSE DRY_RUN SKIP_SELF_UPDATE UPDATE_GENEFI 2>/dev/null || true
        declare -p HAS_ARIA2C HAS_WGET HAS_CURL HAS_PV SELF_UPDATE_DONE 2>/dev/null || true
        declare -p FORCE_UPDATE DOWNLOAD_ONLY 2>/dev/null || true
        declare -p HOME_SNAPSHOT 2>/dev/null || true
        declare -p DEPLOYMENT_START_TIME CANDIDATE_MODIFIED 2>/dev/null || true
        # not AUTO_REBOOT/AUTO_REBOOT_DELAY: they are set only through the
        # environment, which the re-exec keeps. Carrying them in the state
        # handed a pre-2026-08-21 script's default (yes) to this one, so
        # every self-updated upgrade from stable armed a reboot nobody asked
        # for (found by shani-testbed's gate, 2026-09-24).
        declare -p LOCK_ACQUIRED 2>/dev/null || true
        declare -p _BEES_PAUSE_COUNT _BEES_PAUSED _BEES_SERVICE 2>/dev/null || true
    } > "$state_file"
    export SHANIOS_DEPLOY_STATE_FILE="$state_file"
}

#####################################
### Logging System                ###
#####################################

log() {
    local msg
    msg="$(date '+%Y-%m-%d %H:%M:%S') [INFO] $*"
    echo "$msg" >&2
    echo "$msg" >> "$LOG_FILE" 2>/dev/null || true
}

log_verbose() {
    [[ "${VERBOSE}" == "yes" ]] || return 0
    local msg
    msg="$(date '+%Y-%m-%d %H:%M:%S') [DEBUG] $*"
    echo "$msg" >&2
    echo "$msg" >> "$LOG_FILE" 2>/dev/null || true
}

log_success() {
    local msg
    msg="$(date '+%Y-%m-%d %H:%M:%S') [SUCCESS] $*"
    echo -e "\033[0;32m${msg}\033[0m" >&2
    echo "$msg" >> "$LOG_FILE" 2>/dev/null || true
}

log_warn() {
    local msg
    msg="$(date '+%Y-%m-%d %H:%M:%S') [WARNING] $*"
    echo -e "\033[0;33m${msg}\033[0m" >&2
    echo "$msg" >> "$LOG_FILE" 2>/dev/null || true
}

log_error() {
    local msg
    msg="$(date '+%Y-%m-%d %H:%M:%S') [ERROR] $*"
    echo -e "\033[0;31m${msg}\033[0m" >&2
    echo "$msg" >> "$LOG_FILE" 2>/dev/null || true
}

die() {
    local msg
    msg="$(date '+%Y-%m-%d %H:%M:%S') [FATAL] $*"
    echo -e "\033[1;31m${msg}\033[0m" >&2
    echo "$msg" >> "$LOG_FILE" 2>/dev/null || true
    exit 1
}

log_section() {
    local line="=========================================="
    {
        echo ""
        echo "$line"
        echo "  $1"
        echo "$line"
    } >&2
    {
        echo ""
        echo "$line"
        echo "  $1"
        echo "$line"
    } >> "$LOG_FILE" 2>/dev/null || true
}

#####################################
### Helper Functions              ###
#####################################

run_cmd() {
    local IFS=' '   # the global IFS=$'\n\t' would log one argument per line
    if [[ "${DRY_RUN}" == "yes" ]]; then
        log "[DRY-RUN] $*"
        return 0
    fi
    log_verbose "Executing: $*"
    "$@" || { log_error "Command failed: $*"; return 1; }
}

# log, but only before the systemd-inhibit re-exec: the re-exec'd copy runs
# the same startup steps again and would print every line twice.
log_startup() {
    if [[ -n "${SYSTEMD_INHIBITED:-}" ]]; then log_verbose "$@"; else log "$@"; fi
}

validate_nonempty() {
    [[ -n "$1" ]] || die "$2 is empty"
}

format_bytes() {
    numfmt --to=iec "$1" 2>/dev/null || echo "${1}B"
}

format_duration() {
    local secs="$1"
    local h=$(( secs / 3600 ))
    local m=$(( (secs % 3600) / 60 ))
    local s=$(( secs % 60 ))
    if (( h > 0 )); then
        printf '%dh %dm %ds' "$h" "$m" "$s"
    elif (( m > 0 )); then
        printf '%dm %ds' "$m" "$s"
    else
        printf '%ds' "$s"
    fi
}

get_file_size() {
    stat -c%s "$1" 2>/dev/null || echo 0
}

#####################################
### Channel Management            ###
#####################################

read_channel_from_file() {
    local channel=""
    if [[ -f "$CHANNEL_FILE" ]]; then
        channel=$(cat "$CHANNEL_FILE" 2>/dev/null | tr -d '[:space:]' | head -1)
        if [[ -n "$channel" ]] && [[ "$channel" =~ ^[a-zA-Z0-9_-]+$ ]]; then
            channel=$(echo "$channel" | tr '[:upper:]' '[:lower:]')
            case "$channel" in
                stable|latest)
                    log_verbose "Channel from file: $channel"
                    echo "$channel"
                    return 0
                    ;;
                *)
                    log_warn "Invalid channel in $CHANNEL_FILE: $channel"
                    ;;
            esac
        fi
    fi
    echo ""
}

set_update_channel() {
    local channel_arg="${1:-}"
    if [[ -n "$channel_arg" ]]; then
        case "$channel_arg" in
            stable|latest) ;;
            *) die "Invalid channel '${channel_arg}' — must be 'stable' or 'latest'" ;;
        esac
        UPDATE_CHANNEL="$channel_arg"
        UPDATE_CHANNEL_SOURCE="command-line"
        log_verbose "Channel source: command-line (-t $channel_arg)"
        return 0
    fi

    local file_channel
    file_channel=$(read_channel_from_file)
    if [[ -n "$file_channel" ]]; then
        UPDATE_CHANNEL="$file_channel"
        UPDATE_CHANNEL_SOURCE="$CHANNEL_FILE"
        log_verbose "Channel source: $CHANNEL_FILE"
        return 0
    fi

    UPDATE_CHANNEL="stable"
    UPDATE_CHANNEL_SOURCE="default"
    log_verbose "Channel source: default (stable)"
}

#####################################
### Mount Management              ###
#####################################

is_mounted() {
    findmnt -M "$1" &>/dev/null
}

safe_umount() {
    local tgt="$1"
    [[ -n "$tgt" ]] || return 1

    is_mounted "$tgt" || return 0

    if [[ "${DRY_RUN}" == "yes" ]]; then
        log "[DRY-RUN] Would unmount: $tgt"
        return 0
    fi

    _umount_tree "$tgt" || {
        log_warn "Failed to unmount: $tgt"
        return 1
    }
}

# _umount_tree — unmount a mount and everything under it.
# `umount -R` (and `umount -R -l`) walk the submount list entry by entry and
# abort on the first one that errors. Under systemd-nspawn (the test harness,
# containers) an rbind of /proc carries /proc/sys/kernel/random/boot_id
# twice; the second entry is "not mounted" once the first is gone, so both
# recursive forms fail and leave the whole tree mounted (observed live: the
# chroot's /mnt/proc stuck -> /mnt stuck -> restore_candidate deleted a
# still-mounted @green -> `btrfs subvolume sync` waited forever). A plain
# lazy detach (MNT_DETACH) takes the whole subtree off in one call.
_umount_tree() {
    umount -R "$1" 2>/dev/null || umount -R -l "$1" 2>/dev/null || umount -l "$1" 2>/dev/null
}

force_umount_all() {
    local base_dir="$1"
    [[ -n "$base_dir" ]] || return 1

    is_mounted "$base_dir" || return 0

    log_verbose "Force unmounting all under: $base_dir"

    local -a mounts
    mapfile -t mounts < <(findmnt -R -o TARGET -n "$base_dir" 2>/dev/null | sort -r || true)

    if [[ ${#mounts[@]} -eq 0 ]]; then
        is_mounted "$base_dir" || return 0
        mounts=("$base_dir")
    fi

    for mount in "${mounts[@]}"; do
        [[ -n "$mount" ]] && safe_umount "$mount"
    done

    is_mounted "$base_dir" || return 0

    umount -fl "$base_dir" 2>/dev/null
    sleep 0.5

    is_mounted "$base_dir" && { log_warn "Mount persists: $base_dir"; return 1; }
    return 0
}

safe_mount() {
    local src="$1" tgt="$2" opts="$3"
    [[ -n "$src" && -n "$tgt" ]] || die "safe_mount: Invalid arguments"

    if is_mounted "$tgt"; then
        log_verbose "Already mounted: $tgt — unmounting before remount"
        safe_umount "$tgt" || force_umount_all "$tgt" || { log_warn "Could not unmount $tgt before remount"; return 1; }
    fi

    log_verbose "Mounting: $src -> $tgt (opts: $opts)"
    run_cmd mount -o "$opts" "$src" "$tgt" || die "Failed to mount $tgt"
}

#####################################
### Btrfs Helpers                 ###
#####################################

get_booted_subvol() {
    # Keep this parsing logic in sync with the other 3 copies —
    # gen-efi.sh's get_booted_subvol(), shani-update.sh's
    # _get_booted_subvol(), shani-health.sh's _get_booted_subvol() — see
    # AGENTS.md. Only the final not-found handling differs per script.
    local rootflags subvol=""
    rootflags=$(grep -o 'rootflags=[^ ]*' /proc/cmdline 2>/dev/null | cut -d= -f2- || echo "")
    if [[ -n "$rootflags" ]]; then
        subvol=$(grep -oP 'subvol=@?\K[^,]+' <<< "$rootflags" | head -1 || echo "")
        subvol="${subvol#@}"
    fi
    # Fallback: a bare subvol=@name directly on cmdline, no rootflags= wrapper.
    if [[ -z "$subvol" ]]; then
        subvol=$(grep -oP 'subvol=@?\K[^ ,]+' /proc/cmdline 2>/dev/null | head -1 || echo "")
        subvol="${subvol#@}"
    fi
    # Last resort: btrfs default subvolume.
    if [[ -z "$subvol" ]]; then
        subvol=$(btrfs subvolume get-default / 2>/dev/null | awk '{gsub(/@/,""); print $NF}')
    fi
    if [[ -z "$subvol" ]]; then
        die "Cannot detect booted subvolume — /proc/cmdline has no subvol= and btrfs get-default returned nothing. Check that the system booted from a Shani OS slot."
    fi
    echo "$subvol"
}

btrfs_subvol_exists() {
    btrfs subvolume show "$1" &>/dev/null
}

# btrfs_sync — wait for background subvolume deletions to fully complete.
# `btrfs subvolume delete` only removes the directory entry immediately; the
# actual extent/data cleanup happens asynchronously. Call this after deleting
# subvolumes and before relying on the freed space (check_space), before
# unmounting $MOUNT_DIR, or before any operation that re-lists subvolumes and
# should not see stale/half-deleted entries.
btrfs_sync() {
    local mnt="${1:-$MOUNT_DIR}"
    # Bounded: a deleted subvolume that is still mounted somewhere is never
    # cleaned, and an unbounded sync then blocks the deploy (or its emergency
    # rollback) forever. The wait is only an optimisation - callers already
    # handle cleanup still being pending.
    # bees must stay paused across the wait, not just across each delete: its
    # cached root FDs pin the very deletions sync waits for (measured: 4 x 900s
    # timeouts = 60m of a 75m deploy).
    _bees_pause
    timeout "${BTRFS_SYNC_TIMEOUT:-120}" btrfs subvolume sync "$mnt" 2>/dev/null || \
        log_warn "btrfs subvolume sync failed or timed out on ${mnt} — deletion cleanup may still be pending"
    _bees_resume
}


# bees continuously deduplicates identical extents across every subvolume on
# the filesystem — including blue/green and backup snapshots — and picks
# whichever one it scans first as the extent's canonical copy. That choice is
# unknowable and irrelevant to us; what matters is that deleting a subvolume
# that bees has deduped against races bees' own LOGICAL_INO/dedupe ioctls on
# the same shared extents, which is a documented, still-unfixed kernel hang
# (the add_all_parents infinite loop — see Zygo/bees docs/btrfs-kernel.md).
# bees' own docs recommend stopping it before other operations that touch
# many shared-extent refcounts at once (e.g. a full balance); subvolume
# deletion is the same risk class. _bees_pause/_bees_resume use a counter
# so nested calls (e.g. deploy -> restore_candidate -> more deletions) don't
# resume bees prematurely. Only touch the service if it was actually running.
_bees_pause() {
    (( _BEES_PAUSE_COUNT++ == 0 )) || return 0
    _BEES_SERVICE=""
    local uuid
    uuid=$(findmnt -no UUID "$MOUNT_DIR" 2>/dev/null) || return 0
    [[ -n "$uuid" ]] || return 0
    _BEES_SERVICE="beesd@${uuid}.service"
    systemctl is-active --quiet "$_BEES_SERVICE" 2>/dev/null || return 0
    log_verbose "Pausing ${_BEES_SERVICE} before subvolume deletion (depth ${_BEES_PAUSE_COUNT})"
    if systemctl stop "$_BEES_SERVICE" 2>/dev/null; then
        _BEES_PAUSED=1
    else
        log_warn "Failed to stop ${_BEES_SERVICE} — proceeding with deletion anyway"
    fi
}

_bees_resume() {
    (( _BEES_PAUSE_COUNT > 0 )) || return 0
    (( --_BEES_PAUSE_COUNT == 0 )) || return 0
    [[ "${_BEES_PAUSED:-0}" == "1" ]] || return 0
    log_verbose "Resuming ${_BEES_SERVICE}"
    # The restart can transiently fail (observed live: cgroup churn right
    # after the gen-efi chroot teardown) and land in start-limit-hit,
    # leaving dedup silently down after a reported-success deploy — clear
    # any such state and retry before giving up.
    systemctl reset-failed "$_BEES_SERVICE" 2>/dev/null || true
    local _try
    for _try in 1 2 3; do
        if systemctl start "$_BEES_SERVICE" 2>/dev/null; then
            _BEES_PAUSED=0
            return 0
        fi
        sleep 2
        systemctl reset-failed "$_BEES_SERVICE" 2>/dev/null || true
    done
    log_warn "Failed to restart ${_BEES_SERVICE} after 3 attempts — dedup stays down until it is started manually"
    _BEES_PAUSED=0
    return 0
}

# Drop-in replacement for `btrfs subvolume delete` that pauses bees for the
# duration (see _bees_pause above). Matches the existing call sites' style:
# suppresses btrfs's own output, preserves the exit code for && / || / if.
btrfs_subvolume_delete_safe() {
    _bees_pause
    btrfs subvolume delete "$@" &>/dev/null
    local rc=$?
    _bees_resume
    return $rc
}

get_btrfs_available_mb() {
    local bytes
    bytes=$(btrfs filesystem usage -b "$1" 2>/dev/null | awk '/Free \(estimated\):/ {gsub(/[^0-9]/,"",$3); print $3}') || true
    if [[ -n "$bytes" && "$bytes" -gt 0 ]]; then
        echo "$((bytes / 1024 / 1024))"
    else
        echo "0"
    fi
}

#####################################
### Mirror Discovery              ###
#####################################


get_remote_file_size() {
    local url="$1"
    local size=0

    if (( HAS_CURL )); then
        # Use -L to follow redirects, increase max redirects and timeouts
        size=$(timeout 30 curl -sIL \
            --connect-timeout 10 \
            --max-time 25 \
            --max-redirs 20 \
            "$url" 2>/dev/null | \
            grep -i "^content-length:" | \
            tail -1 | \
            awk '{print $2}' | \
            tr -d '\r\n ' || echo "0")

        # If we got a small size, it might be a redirect page - try with range request
        if [[ "$size" =~ ^[0-9]+$ ]] && (( size == 0 || (size > 0 && size < 1048576) )); then
            log_verbose "Got small size ($size), retrying with range request..."
            local range_size
            range_size=$(timeout 30 curl -sI \
                --connect-timeout 10 \
                --max-time 25 \
                --max-redirs 20 \
                --location \
                -r 0-0 \
                "$url" 2>/dev/null | \
                grep -i "^content-range:" | \
                awk -F'/' '{print $2}' | \
                tr -d '\r\n ' || echo "0")

            if [[ "$range_size" =~ ^[0-9]+$ ]] && (( range_size > size )); then
                log_verbose "Range request got better size: $range_size"
                size="$range_size"
            fi
        fi

    elif (( HAS_WGET )); then
        # wget follows redirects by default, increase max redirects
        size=$(timeout 30 wget -q --spider -S \
            --max-redirect=20 \
            --timeout=20 \
            --tries=1 \
            "$url" 2>&1 | \
            grep -i "^  Content-Length:" | \
            tail -1 | \
            awk '{print $2}' | \
            tr -d '\r\n ' || echo "0")

        # Try range request if size seems wrong
        if [[ "$size" =~ ^[0-9]+$ ]] && (( size == 0 || (size > 0 && size < 1048576) )); then
            log_verbose "Got small size ($size), retrying with range request..."
            local range_output
            range_output=$(timeout 30 wget -q --spider -S \
                --max-redirect=20 \
                --timeout=20 \
                --tries=1 \
                --header="Range: bytes=0-0" \
                "$url" 2>&1 || echo "")

            local range_size
            range_size=$(echo "$range_output" | \
                grep -i "^  Content-Range:" | \
                awk -F'/' '{print $2}' | \
                tr -d '\r\n ' || echo "0")

            if [[ "$range_size" =~ ^[0-9]+$ ]] && (( range_size > size )); then
                log_verbose "Range request got better size: $range_size"
                size="$range_size"
            fi
        fi
    fi

    # Validate size is numeric and positive
    if [[ "$size" =~ ^[0-9]+$ ]] && (( size > 0 )); then
        echo "$size"
    else
        echo "0"
    fi
}

download_from_r2() {
    local filepath="$1" output="$2" is_small="${3:-0}"

    [[ -z "${R2_BASE_URL:-}" ]] && return 1

    local url="${R2_BASE_URL}/${filepath}"
    log_verbose "Trying R2: $url"

    if (( is_small )); then
        local temp_output="${output}.tmp"
        if (( HAS_WGET )); then
            timeout 20 wget -q --timeout=15 --tries=2 -O "$temp_output" "$url" 2>/dev/null && \
                [[ -f "$temp_output" && -s "$temp_output" ]] && \
                mv "$temp_output" "$output" && return 0
            rm -f "$temp_output"
        fi
        if (( HAS_CURL )); then
            timeout 20 curl -fsSL --max-time 15 --retry 1 -o "$temp_output" "$url" 2>/dev/null && \
                [[ -f "$temp_output" && -s "$temp_output" ]] && \
                mv "$temp_output" "$output" && return 0
            rm -f "$temp_output"
        fi
        return 1
    fi

    (( HAS_ARIA2C )) && { download_with_tool aria2c "$url" "$output" 2>/dev/null && return 0; }
    (( HAS_WGET ))   && { download_with_tool wget   "$url" "$output" 2>/dev/null && return 0; }
    (( HAS_CURL ))   && { download_with_tool curl   "$url" "$output" 2>/dev/null && return 0; }
    return 1
}

discover_mirror() {
    local sf_url="$1"

    if (( HAS_CURL )); then
        log_verbose "Attempting curl discovery"
        local discovered
        discovered=$(timeout 30 curl -sL -w '%{url_effective}' \
            --max-redirs 20 \
            --connect-timeout 10 \
            --max-time 25 \
            -o /dev/null \
            "$sf_url" 2>/dev/null | \
            grep -E '^https?://' | \
            tail -1 | \
            tr -d '\r\n' | \
            xargs)

        log_verbose "Curl extracted: ${discovered:-none}"

        if [[ -n "$discovered" ]] && [[ "$discovered" =~ ^https?://[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*/.+ ]]; then
            local base_url
            base_url=$(dirname "$discovered")
            log_verbose "Curl discovered: $base_url"
            echo "$base_url"
            return 0
        fi
    fi

    if (( HAS_WGET )); then
        log_verbose "Attempting wget discovery"

        local spider_output
        spider_output=$(timeout 30 wget --max-redirect=20 --spider -S "$sf_url" 2>&1 | \
            grep -E '^ +(HTTP|Location):' || echo "")

        if [[ "${VERBOSE}" == "yes" ]]; then
            log_verbose "Spider output (first 20 lines):"
            echo "$spider_output" | head -20 >&2
        fi

        # Extract final Location header
        local final_url
        final_url=$(echo "$spider_output" | \
            grep -i '^  Location: ' | \
            tail -1 | \
            sed 's/^  Location: //' | \
            tr -d '\r\n' | \
            xargs)

        log_verbose "Extracted URL: ${final_url:-none}"

        if [[ -n "$final_url" ]] && [[ "$final_url" =~ ^https?://[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*/.+ ]]; then
            local base_url
            base_url=$(dirname "$final_url")
            log_verbose "Wget discovered: $base_url"
            echo "$base_url"
            return 0
        fi
    fi

    echo ""
}

# Status code of the last HTTP response in wget -S / curl -IL output
# (HTTP/1.1 and HTTP/2 alike), so redirects are judged by where they end.
_final_http_status() {
    grep -oE 'HTTP/[0-9.]+ [0-9]{3}' <<< "$1" | tail -1 | awk '{print $2}'
}

validate_mirror() {
    local mirror_url="$1"

    [[ -z "$mirror_url" ]] && return 1

    log_verbose "Validating mirror: $mirror_url"

    # Quick check to verify mirror responds
    if (( HAS_WGET )); then
        local response
        response=$(timeout 20 wget -q --spider -S --timeout=15 --tries=1 \
            "$mirror_url" 2>&1 || echo "")

        log_verbose "Wget validation response: ${response:0:200}"

        # Judge the LAST status line: a mirror that 301s to a 404 is not valid
        if [[ "$(_final_http_status "$response")" == 2* ]]; then
            log_verbose "Mirror validation: PASS (wget)"
            return 0
        fi
    elif (( HAS_CURL )); then
        local response
        response=$(timeout 20 curl -sIL --connect-timeout 8 --max-time 15 \
            "$mirror_url" 2>&1 || echo "")

        log_verbose "Curl validation response: ${response:0:200}"

        if [[ "$(_final_http_status "$response")" == 2* ]]; then
            log_verbose "Mirror validation: PASS (curl)"
            return 0
        fi
    fi

    log_verbose "Mirror validation: FAIL"
    return 1
}

get_mirror_url() {
    local project="$1" filepath="$2" filename="$3"
    local mirror_cache="$DOWNLOAD_DIR/mirror.url"

    # Check cached mirror and validate it
    if [[ -f "$mirror_cache" ]]; then
        local cached
        cached=$(cat "$mirror_cache" 2>/dev/null | head -1 | tr -d '\r\n' | xargs)
        if [[ -n "$cached" ]]; then
            # The cache holds the mirror root (.../project/<name>), so every
            # filepath (gnome vs gnome/<version>) gets its own directory
            local full_url="${cached}/${filepath}/${filename}"
            log_verbose "Testing cached mirror: $(echo "$cached" | sed -E 's|https://([^/]+).*|\1|')"

            if validate_mirror "$full_url"; then
                log_verbose "Cached mirror valid"
                echo "$full_url"
                return 0
            else
                log_verbose "Cached mirror failed validation, removing"
                rm -f "$mirror_cache"
            fi
        fi
    fi

    # Construct SourceForge URL with /download endpoint (critical for proper redirects)
    local sf_url="https://sourceforge.net/projects/${project}/files/${filepath}/${filename}/download"

    log "Discovering mirror from SourceForge..."

    local base_url
    base_url=$(discover_mirror "$sf_url")

    # Clean and validate discovered mirror
    if [[ -n "$base_url" ]]; then
        # Sanitize the base_url
        base_url=$(echo "$base_url" | tr -d '\r\n' | xargs)

        log_verbose "Discovered base URL: $base_url"

        # Validate it's a proper URL
        if [[ ! "$base_url" =~ ^https?://[a-zA-Z0-9] ]]; then
            log_warn "Discovered base_url has invalid format: ${base_url:0:100}"
            base_url=""
        fi
    else
        log_verbose "No base URL discovered"
    fi

    # Validate discovered mirror
    if [[ -n "$base_url" ]]; then
        local full_url="${base_url}/${filename}"
        log_verbose "Testing mirror: $full_url"

        if validate_mirror "$full_url"; then
            local mirror_host
            mirror_host=$(echo "$base_url" | sed -E 's|https?://([^/]+).*|\1|')
            log_success "Mirror validated: $mirror_host"
            # Cache only the root; skip caching if the layout is unexpected
            if [[ "$base_url" == */"$filepath" ]]; then
                mkdir -p "$DOWNLOAD_DIR"
                echo "${base_url%/"$filepath"}" > "$mirror_cache"
            fi
            echo "$full_url"
            return 0
        else
            log_warn "Discovered mirror failed validation"
        fi
    fi

    # Ultimate fallback: use SourceForge direct download URL (slower but reliable)
    log_warn "Mirror discovery failed, using SourceForge direct"
    local fallback_url="https://sourceforge.net/projects/${project}/files/${filepath}/${filename}/download"
    log_verbose "Fallback URL: ${fallback_url}"

    # Don't cache the fallback URL as it will redirect on each use
    echo "$fallback_url"
    return 0
}

#####################################
### Download System               ###
#####################################

validate_download() {
    local file="$1" expected_size="${2:-0}" is_final="${3:-1}"

    [[ -f "$file" ]] || { log_error "File not found: $file"; return 1; }

    local size
    size=$(get_file_size "$file")

    # Check minimum size threshold
    local min_size="$MIN_FILE_SIZE"
    if (( expected_size > 0 )); then
        min_size="$expected_size"
    fi

    if (( size < min_size )); then
        log_error "File too small: $(basename "$file") is $(format_bytes "$size"), expected at least $(format_bytes "$min_size")"
        return 1
    fi

    # Get actual disk usage
    local disk_usage
    disk_usage=$(du -b "$file" 2>/dev/null | awk '{print $1}')

    if (( disk_usage > 0 && size > 0 )); then
        local usage_ratio
        usage_ratio=$((disk_usage * 100 / size))
        log_verbose "Disk usage: $(format_bytes "$disk_usage") / $(format_bytes "$size") (${usage_ratio}%)"

        # ONLY check for sparse files if this is a final validation
        # (i.e., download tool claims to be done)
        if (( is_final )); then
            # Only flag as preallocated if disk usage is extremely low (< 5%)
            # — btrfs transparent compression can legitimately yield 40-60% ratios
            if (( expected_size > 0 && size == expected_size && usage_ratio < 5 )); then
                log_error "File appears preallocated but incomplete: $(format_bytes "$disk_usage") actual vs $(format_bytes "$size") apparent"
                return 1
            fi
        fi
    else
        # Zero disk usage = completely preallocated
        if (( size > 0 )); then
            log_error "File appears to be preallocated but contains no real data (0 bytes written) — download tool may have failed silently"
            return 1
        fi
    fi

    # Check for aria2c control files (indicates incomplete download)
    if [[ -f "${file}.aria2" ]]; then
        log_error "aria2c control file exists — download is incomplete and cannot be used"
        return 1
    fi

    # Detect HTML/XML error pages
    if file "$file" 2>/dev/null | grep -qi "html\|xml"; then
        log_error "Downloaded file appears to be an HTML/XML error page, not a valid image — the server may have returned an error"
        return 1
    fi

    # Validate zstd files - ONLY run full integrity check if final validation
    if [[ "$file" == *.zst ]]; then
        if ! file "$file" 2>/dev/null | grep -qiE "zstandard|zst compressed"; then
            log_warn "File has .zst extension but does not appear to be a valid zstandard archive — download may be corrupt"
            return 1
        fi
    fi

    log_verbose "Validation passed: $(format_bytes "$size")"
    return 0
}

download_with_tool() {
    local tool="$1" url="$2" output="$3"

    # Sanitize URL
    url=$(echo "$url" | tr -d '\r\n' | xargs)

    # Validate URL format
    if [[ ! "$url" =~ ^https?://[a-zA-Z0-9] ]]; then
        log_error "Invalid URL format: ${url:0:100}"
        return 1
    fi

    local wget_base_opts=(
        --retry-connrefused
        --waitretry=30
        --read-timeout=60
        --timeout=60
        --tries=3
        --dns-timeout=30
        --connect-timeout=30
        --prefer-family=IPv4
    )
    [[ -t 2 ]] && wget_base_opts+=(--show-progress --progress=bar:force)

    local curl_base_opts=(
        --fail
        --location
        --max-time 600
        --retry 5
        --retry-delay 5
        --retry-connrefused
        --connect-timeout 30
        --progress-bar
        --remote-time
    )
    [[ ! -t 2 ]] && curl_base_opts+=(--silent)

    local aria2c_base_opts=(
        --allow-overwrite=true
        --auto-file-renaming=false
        --conditional-get=false
        --remote-time=true
        --file-allocation=none
        --timeout=60
        --max-tries=5
        --retry-wait=5
        --console-log-level=error
        --summary-interval=0
        --max-resume-failure-tries=10
        --connect-timeout=30
    )

    case "$tool" in
        aria2c)
            if [[ "$url" == *"downloads.shani.dev"* ]]; then
                # R2: resume supported, use multiple connections
                local _connections=4
                aria2c "${aria2c_base_opts[@]}" \
                    --continue=true \
                    --max-connection-per-server="${_connections}" \
                    --split="${_connections}" \
                    --dir="$(dirname "$output")" \
                    --out="$(basename "$output")" \
                    "$url"
            else
                # SourceForge: no resume, no multi-connection, start fresh
                rm -f "$output" "${output}.aria2"
                aria2c "${aria2c_base_opts[@]}" \
                    --continue=false \
                    --max-connection-per-server=1 \
                    --split=1 \
                    --dir="$(dirname "$output")" \
                    --out="$(basename "$output")" \
                    "$url"
            fi
            ;;
        wget)
            if [[ "$url" == *"downloads.shani.dev"* ]]; then
                wget "${wget_base_opts[@]}" --continue -O "$output" "$url"
            else
                rm -f "$output"
                wget "${wget_base_opts[@]}" -O "$output" "$url"
            fi
            ;;
        curl)
            if [[ "$url" == *"downloads.shani.dev"* ]]; then
                curl "${curl_base_opts[@]}" --continue-at - --output "$output" "$url"
            else
                rm -f "$output"
                curl "${curl_base_opts[@]}" --output "$output" "$url"
            fi
            ;;
        *)
            return 1
            ;;
    esac
}

download_file() {
    local url="$1" output="$2" is_small="${3:-0}" expected_size="${4:-0}"

    mkdir -p "$(dirname "$output")"

    # Small files - simplified approach
    if (( is_small )); then
        local temp_output="${output}.tmp"

        if (( HAS_WGET )); then
            if timeout 20 wget -q --timeout=15 --tries=2 -O "$temp_output" "$url" 2>/dev/null; then
                if [[ -f "$temp_output" ]] && [[ -s "$temp_output" ]]; then
                    mv "$temp_output" "$output" 2>/dev/null && return 0
                fi
            fi
            rm -f "$temp_output"
        fi

        if (( HAS_CURL )); then
            if timeout 20 curl -fsSL --max-time 15 --retry 1 -o "$temp_output" "$url" 2>/dev/null; then
                if [[ -f "$temp_output" ]] && [[ -s "$temp_output" ]]; then
                    mv "$temp_output" "$output" 2>/dev/null && return 0
                fi
            fi
            rm -f "$temp_output"
        fi

        return 1
    fi

    # Large files - intelligent retry with resume
    local -a downloaders=()
    (( HAS_ARIA2C )) && downloaders+=(aria2c)
    (( HAS_WGET )) && downloaders+=(wget)
    (( HAS_CURL )) && downloaders+=(curl)

    if [[ ${#downloaders[@]} -eq 0 ]]; then
        log_error "No download tools available"
        return 1
    fi

    # Try each tool multiple times before giving up
    local max_tool_attempts=3

    for tool in "${downloaders[@]}"; do
        local attempt=0

        while (( attempt < max_tool_attempts )); do
            attempt=$((attempt + 1))
            log_verbose "Attempting $tool (try ${attempt}/${max_tool_attempts})..."

            # Check existing file state before download
            if [[ -f "$output" ]]; then
                local current_size
                current_size=$(get_file_size "$output")
                local disk_usage
                disk_usage=$(du -b "$output" 2>/dev/null | awk '{print $1}')

                if (( current_size > 0 && disk_usage == 0 )); then
                    # Completely preallocated, no real data
                    log_verbose "Removing completely preallocated file"
                    rm -f "$output" "${output}.aria2"
                elif (( current_size > 0 )); then
                    local usage_ratio
                    usage_ratio=$((disk_usage * 100 / current_size))
                    log_verbose "Found partial: $(format_bytes "$disk_usage") actual / $(format_bytes "$current_size") apparent (${usage_ratio}%)"

                    # ANY real data is worth keeping for resume
                    # Don't delete partial downloads just because they're sparse
                fi
            fi

            if download_with_tool "$tool" "$url" "$output"; then
                if [[ -f "$output" ]] && [[ -s "$output" ]]; then
                    # Check if download tool actually completed or just preallocated
                    local final_size
                    final_size=$(get_file_size "$output")
                    local final_usage
                    final_usage=$(du -b "$output" 2>/dev/null | awk '{print $1}')

                    if (( final_usage > 0 )); then
                        local final_ratio
                        final_ratio=$((final_usage * 100 / final_size))

                        # If tool claims done but file is mostly empty, it's preallocated
                        if (( expected_size > 0 && final_ratio < 5 )); then
                            log_verbose "$tool preallocated file but didn't complete (${final_ratio}%), retrying..."
                            # Don't delete - it might have written some data
                            sleep 3
                            continue
                        fi
                    fi

                    log_verbose "$tool succeeded"
                    # Clean up control files on success
                    rm -f "${output}.aria2" "${output}.tmp"
                    return 0
                else
                    log_verbose "$tool completed but no valid output"
                fi
            fi

            # Check if we made actual progress
            if [[ -f "$output" ]]; then
                local new_size
                new_size=$(get_file_size "$output")
                local new_usage
                new_usage=$(du -b "$output" 2>/dev/null | awk '{print $1}')

                if (( new_usage > 0 )); then
                    log_verbose "Progress: $(format_bytes "$new_usage") actual data written"
                    # If we have real partial data, retry with same tool
                    if (( attempt < max_tool_attempts )); then
                        log_verbose "Retrying with $tool to resume..."
                        sleep 3
                        continue
                    fi
                fi
            fi

            # If no progress and more attempts left, try again
            if (( attempt < max_tool_attempts )); then
                log_verbose "$tool attempt ${attempt} failed, retrying..."
                sleep 5
            fi
        done

        log_verbose "$tool exhausted all attempts, trying next tool"
    done

    # All tools failed
    log_error "All download tools failed"
    return 1
}

#####################################
### Verification                  ###
#####################################

verify_sha256() {
    local file="$1" sha_file="$2"
    log_verbose "Verifying SHA256 checksum..."

    local expected
    expected=$(awk '{print $1}' "$sha_file" 2>/dev/null | head -1 | tr -d '[:space:]') || true
    local actual
    actual=$(sha256sum "$file" 2>/dev/null | awk '{print $1}' | tr -d '[:space:]') || true

    [[ -z "$expected" || -z "$actual" ]] && { log_error "Could not read checksums for verification"; return 1; }

    if [[ "$expected" != "$actual" ]]; then
        log_error "SHA256 checksum mismatch — download may be corrupt"
        log_error "Expected: $expected"
        log_error "Got:      $actual"
        return 1
    fi

    log_success "SHA256 checksum verified"
    return 0
}

verify_gpg() {
    local file="$1" sig="$2"
    log_verbose "Verifying GPG signature..."

    local gpg_temp
    gpg_temp=$(mktemp -d /run/shanios-gpg.XXXXXX)
    local old_gnupghome="${GNUPGHOME:-}"
    export GNUPGHOME="$gpg_temp"
    chmod 700 "$gpg_temp"

    local result=1
    local key_imported=0

    # Prefer the bundled key — fast, offline, no keyserver dependency.
    local bundled_key="/etc/shani-keys/signing.asc"
    if [[ -f "$bundled_key" ]]; then
        if gpg --batch --quiet --import "$bundled_key" 2>/dev/null; then
            log_verbose "GPG key imported from bundled key: ${bundled_key}"
            key_imported=1
        else
            log_warn "Bundled key import failed — falling back to keyservers"
        fi
    fi

    # Keyserver fallback — triggered when:
    #   (a) bundled key is missing or failed to import, OR
    #   (b) bundled key imported but its fingerprint does not match GPG_KEY_ID.
    #       This covers GPG key rotation: the running system still has the old
    #       signing.asc but shani-deploy has been updated to expect the new key.
    #       Without this check the old key imports fine (key_imported=1) and
    #       keyservers are never tried, permanently blocking the transition update.
    local fp_check
    # || true: gpg exits nonzero ("No public key") whenever GPG_KEY_ID isn't
    # in this fresh GNUPGHOME yet -- exactly the case the `if` right below
    # exists to handle (bundled key missing/failed to import). Without the
    # guard, pipefail turns that into a bare-assignment abort under set -e,
    # crashing image verification before the keyserver fallback ever runs.
    fp_check=$(gpg --batch --with-colons --fingerprint "$GPG_KEY_ID" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}') || true
    if (( ! key_imported )) || [[ "$fp_check" != "$GPG_KEY_ID" ]]; then
        if [[ "$fp_check" != "$GPG_KEY_ID" ]] && (( key_imported )); then
            log_warn "Bundled signing key does not match expected key ID — GPG key rotation in progress, fetching new key from keyservers"
        fi
        local keyservers=(keys.openpgp.org keyserver.ubuntu.com pgp.mit.edu)
        for keyserver in "${keyservers[@]}"; do
            if gpg --batch --quiet --keyserver "$keyserver" --recv-keys "$GPG_KEY_ID" 2>/dev/null; then
                log_verbose "GPG key imported from keyserver: $keyserver"
                key_imported=1
                break
            fi
        done
        (( key_imported )) || log_warn "Could not import GPG signing key — signature verification may fail"
    fi

    local fp
    # || true: same reasoning as fp_check above -- if none of the keyserver
    # fallbacks succeeded (offline/firewalled), gpg still exits nonzero here,
    # and this bare assignment must not crash past the log_warn already
    # issued above for that case.
    fp=$(gpg --batch --with-colons --fingerprint "$GPG_KEY_ID" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}') || true
    if [[ "$fp" == "$GPG_KEY_ID" ]] && gpg --batch --verify "$sig" "$file" 2>/dev/null; then
        log_success "GPG signature verified"
        result=0
    else
        log_error "GPG signature verification failed — image may be tampered with"
    fi

    rm -rf "$gpg_temp"
    if [[ -n "$old_gnupghome" ]]; then
        export GNUPGHOME="$old_gnupghome"
    else
        unset GNUPGHOME
    fi
    return $result
}

#####################################
### System Checks                 ###
#####################################

check_root() {
    if [[ $(id -u) -ne 0 ]]; then
        local self
        self=$(readlink -f "$0")
        if command -v pkexec &>/dev/null; then
            exec pkexec env \
                "DISPLAY=${DISPLAY:-}" \
                "XAUTHORITY=${XAUTHORITY:-}" \
                "WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-}" \
                "XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-}" \
                "$self" "${ORIGINAL_ARGS[@]}"
        elif command -v sudo &>/dev/null; then
            exec sudo "$self" "${ORIGINAL_ARGS[@]}"
        else
            die "Must run as root — re-run with sudo or as root user"
        fi
    fi
    # Now confirmed root — safe to create state dir under /run
    STATE_DIR=$(mktemp -d /run/shanios-deploy-state.XXXXXX)
    export STATE_DIR
}

# Serializes shani-deploy invocations so a fleet timer, cron entry, and a
# manual run can't race on the same staging subvolume/downloads dir. Held via
# an flock'd file descriptor rather than a PID file so the lock survives this
# script's own self-exec (self_update/inhibit_system both exec(3) a new
# process image, and bash file descriptors are not close-on-exec by default).
# LOCK_ACQUIRED is exported once the lock is taken so a re-exec'd instance
# recognizes it already owns it and skips reacquiring — a fresh open()+flock()
# on the same path from the same process tree would otherwise fail, since
# flock ownership is per open-file-description, not per process.
acquire_deploy_lock() {
    [[ -n "$LOCK_ACQUIRED" ]] && { log_verbose "Deployment lock already held by this process tree"; return 0; }

    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
    exec {SHANIOS_LOCK_FD}>"$LOCK_FILE" || die "Cannot open lock file: $LOCK_FILE"
    flock -n "$SHANIOS_LOCK_FD" || \
        die "Another shani-deploy is already running (lock: $LOCK_FILE)"
    export LOCK_ACQUIRED=1
    log_verbose "Acquired deployment lock ($LOCK_FILE)"
}

check_internet() {
    log_startup "Checking internet connectivity..."
    # Try ICMP first (fastest), then fall back to HTTP HEAD for environments
    # where ICMP is blocked (corporate firewalls, VPNs, containers).
    if ping -c1 -W2 8.8.8.8 &>/dev/null; then
        log_verbose "Internet connectivity OK (ping)"
        return 0
    fi
    if (( HAS_CURL )) && timeout 10 curl -fsSL --max-time 8 --head https://downloads.shani.dev &>/dev/null; then
        log_verbose "Internet connectivity OK (curl)"
        return 0
    fi
    if (( HAS_WGET )) && timeout 10 wget -q --spider --timeout=8 https://downloads.shani.dev &>/dev/null; then
        log_verbose "Internet connectivity OK (wget)"
        return 0
    fi
    die "No internet connection — check your network and try again"
}

check_tools() {
    log_verbose "Checking required tools"
    (( HAS_ARIA2C || HAS_WGET || HAS_CURL )) || \
        die "No download tool found — install aria2c, wget, or curl and try again"
    log_verbose "Download tools available: ${HAS_ARIA2C:+aria2c }${HAS_WGET:+wget }${HAS_CURL:+curl}"
}

set_environment() {
    [[ -f /etc/shani-version && -f /etc/shani-profile ]] || \
        die "Missing system identity files (/etc/shani-version or /etc/shani-profile) — system may be corrupted"

    LOCAL_VERSION=$(tr -cd '0-9' < /etc/shani-version)
    LOCAL_PROFILE=$(tr -cd 'a-z0-9_-' < /etc/shani-profile)

    validate_nonempty "$LOCAL_VERSION" "LOCAL_VERSION"
    validate_nonempty "$LOCAL_PROFILE" "LOCAL_PROFILE"

    log_startup "Running system: v${LOCAL_VERSION} profile=${LOCAL_PROFILE}"
    log_startup "Update channel: ${UPDATE_CHANNEL} (source: ${UPDATE_CHANNEL_SOURCE})"
}

#####################################
### Self-Update                   ###
#####################################

self_update() {
    [[ -n "${SELF_UPDATE_DONE:-}" ]] && { log_verbose "Script self-update already done this session, skipping"; return 0; }
    if [[ "${SKIP_SELF_UPDATE}" == "yes" ]]; then
        log_startup "Script self-update skipped (--skip-self-update)"
        return 0
    fi
    if [[ -f "$DEPLOY_PENDING" ]]; then
        log_warn "Script self-update skipped — a deployment is mid-flight (pending flag exists). Run --rollback if this is unexpected."
        return 0
    fi

    export SELF_UPDATE_DONE=1
    persist_state

    local script_path
    script_path=$(readlink -f "$0")
    local temp
    temp=$(mktemp /run/shanios-selfupdate.XXXXXX)

    log "Checking for script updates..."

    local self_update_url="https://raw.githubusercontent.com/shani8dev/shani-deploy/refs/heads/main/scripts/shani-deploy.sh"
    local temp_sha="${temp}.sha256"
    local temp_asc="${temp}.asc"

    # Same trust boundary as the OS image download (verify_sha256 + verify_gpg,
    # signed with $GPG_KEY_ID) — a downloaded script that is not both
    # checksum-correct AND GPG-signed by the shanios key is NEVER executed.
    # Any failure below (download, checksum, signature, sanity check) falls
    # closed: keep running the current, already-trusted copy.
    if download_file "$self_update_url" "$temp" 1 && \
       download_file "${self_update_url}.sha256" "$temp_sha" 1 && \
       download_file "${self_update_url}.asc" "$temp_asc" 1; then
        if verify_sha256 "$temp" "$temp_sha" && verify_gpg "$temp" "$temp_asc"; then
            if grep -q "#!/bin/bash" "$temp" && grep -q "shanios-deploy" "$temp"; then
                if ! cmp -s "$script_path" "$temp"; then
                    chmod +x "$temp"
                    log_success "Script updated and signature-verified — re-executing with new version..."
                    # Clean up STATE_DIR before exec — EXIT trap won't fire after exec
                    cleanup_state
                    # Preserve LOCK_ACQUIRED so re-exec'd process knows it holds the lock
                    export LOCK_ACQUIRED=1
                    rm -f "$temp_sha" "$temp_asc"
                    if [[ ${#ORIGINAL_ARGS[@]} -gt 0 ]]; then
                        exec /bin/bash "$temp" "${ORIGINAL_ARGS[@]}"
                    else
                        exec /bin/bash "$temp"
                    fi
                else
                    log_verbose "Script is already up to date"
                fi
            else
                log_warn "Downloaded script passed SHA256/GPG verification but failed content sanity check — keeping current version"
            fi
        else
            log_error "Self-update failed SHA256/GPG verification — refusing to run downloaded script, keeping current version"
        fi
    else
        log_verbose "Could not fetch script update (or its .sha256/.asc) — continuing with current version"
    fi

    rm -f "$temp" "$temp_sha" "$temp_asc"
}


#####################################
### System Inhibit                ###
#####################################

inhibit_system() {
    local depth="${SYSTEMD_INHIBIT_DEPTH:-0}"
    (( depth >= MAX_INHIBIT_DEPTH )) && return 0
    [[ -n "${SYSTEMD_INHIBITED:-}" ]] && return 0

    export SYSTEMD_INHIBITED=1
    export SYSTEMD_INHIBIT_DEPTH=$((depth + 1))
    log "Inhibiting system power events (sleep/shutdown/hibernate) during deployment..."

    local script_path
    script_path=$(readlink -f "$0")

    # Clean up STATE_DIR before exec — EXIT trap won't fire after exec
    cleanup_state

    # Explicitly pass SHANIOS_DEPLOY_STATE_FILE via env so it survives the
    # systemd-inhibit exec regardless of whether it preserves the environment
    local state_env=()
    [[ -n "${SHANIOS_DEPLOY_STATE_FILE:-}" ]] && \
        state_env=(env "SHANIOS_DEPLOY_STATE_FILE=$SHANIOS_DEPLOY_STATE_FILE")
    # Preserve LOCK_ACQUIRED so re-exec'd process knows it holds the lock
    [[ -n "${LOCK_ACQUIRED:-}" ]] && state_env+=("LOCK_ACQUIRED=1")

    local _inhibit_opts=(
        --what=idle:sleep:shutdown:handle-power-key:handle-suspend-key:handle-hibernate-key:handle-lid-switch
        --who="shanios-deployment" --why="System update in progress"
    )
    if [[ ${#ORIGINAL_ARGS[@]} -gt 0 ]]; then
        exec "${state_env[@]}" systemd-inhibit "${_inhibit_opts[@]}" \
            "$script_path" "${ORIGINAL_ARGS[@]}"
    else
        exec "${state_env[@]}" systemd-inhibit "${_inhibit_opts[@]}" \
            "$script_path"
    fi
}

#####################################
### Cleanup Functions             ###
#####################################

# cleanup_old_backups — keep only the most recent subvolume backup per slot.
# Runs lazily after a successful deploy. Does NOT touch the ESP.
cleanup_old_backups() {
    log_verbose "Scanning for old backup subvolumes to clean up..."
    set +e

    is_mounted "$MOUNT_DIR" || { log_verbose "Skipping backup cleanup — root filesystem not mounted"; set -e; return 1; }

    for slot in blue green; do
        mapfile -t backups < <(btrfs subvolume list "$MOUNT_DIR" 2>/dev/null | \
            awk -v slot="${slot}" '$0 ~ slot"_backup_" {print $NF}' | sort -r)

        local backup_count=${#backups[@]}
        if (( backup_count == 0 )); then
            log_verbose "No backups found for @${slot}"
            continue
        fi

        log_verbose "Found ${backup_count} backup(s) for slot '${slot}'"

        if (( backup_count == 1 )); then
            log_verbose "Only one backup for @${slot} (${backups[0]}) — nothing to clean"
        elif (( backup_count > 1 )); then
            log "Keeping latest backup for @${slot} (${backups[0]}), deleting $((backup_count-1)) older backup(s)"
            for (( i=1; i<backup_count; i++ )); do
                local backup="${backups[i]}"
                local clean_backup="${backup#@}"

                # Validate backup name format: slot_backup_TIMESTAMP
                # Timestamp is 10-14 digits covering YYYYMMDDHHmm (12) and YYYYMMDDHHmmSS (14).
                [[ ! "$clean_backup" =~ ^(blue|green)_backup_[0-9]{10,14}$ ]] && {
                    log_warn "Skipping invalid backup name: ${backup}"
                    continue
                }

                [[ -n "${BACKUP_NAME:-}" && "$backup" == "@${BACKUP_NAME}" ]] && continue

                [[ "${DRY_RUN}" == "yes" ]] && { log "[DRY-RUN] Would delete: ${backup}"; continue; }
                btrfs property set -f -ts "$MOUNT_DIR/${backup}" ro false 2>/dev/null || true
                if btrfs_subvolume_delete_safe "$MOUNT_DIR/${backup}"; then
                    log_success "Deleted: ${backup}"
                else
                    log_warn "Failed to delete: ${backup}"
                fi
            done
        fi
    done

    btrfs_sync "$MOUNT_DIR"

    set -e
    return 0
}

cleanup_downloads() {
    log_verbose "Scanning for old download files to clean up..."
    [[ ! -d "$DOWNLOAD_DIR" ]] && return 0

    # Identify the current image set — protect these regardless of age.
    local latest_image
    latest_image=$(find "$DOWNLOAD_DIR" -maxdepth 1 -type f -name "shanios-*.zst" \
        -printf "%T@ %p\n" 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2-)

    local count=0 protected=0
    while IFS= read -r file; do
        [[ -z "$file" ]] && continue

        if [[ -n "$latest_image" ]]; then
            local file_base
            file_base=$(basename "$file")
            local latest_base
            latest_base=$(basename "$latest_image")

            # Protect the current image and all its sidecar files.
            if [[ "$file_base" == "$latest_base" ]] || \
               [[ "$file_base" == "${latest_base}.sha256" ]] || \
               [[ "$file_base" == "${latest_base}.asc" ]] || \
               [[ "$file_base" == "${latest_base}.verified" ]]; then
                protected=$((protected + 1))
                continue
            fi
        fi

        if [[ "${DRY_RUN}" == "yes" ]]; then
            log "[DRY-RUN] Would delete: $(basename "$file")"
            count=$((count + 1))
        elif rm -f "$file" 2>/dev/null; then
            log_verbose "Deleted: $(basename "$file")"
            count=$((count + 1))
        fi
    done < <(find "$DOWNLOAD_DIR" -maxdepth 1 -type f \
        \( -name "shanios-*.zst*" -o -name "*.aria2" -o -name "*.part" -o -name "*.tmp" \) \
        2>/dev/null)

    (( count > 0 )) && log "Cleaned $count old download file(s) from ${DOWNLOAD_DIR}"
    (( count == 0 )) && log_verbose "No old downloads to clean in ${DOWNLOAD_DIR}"
    (( protected > 0 )) && log_verbose "Protected $protected current file(s)"
    # Explicit return: the last statement above is a bare `(( )) && action`,
    # which is the function's return value when called bare. protected == 0
    # is a normal outcome (first run, right after a fresh cleanup) and must
    # not look like a function failure to a caller that isn't guarding it.
    return 0
}


optimize_storage() {
    set +e
    log_section "Storage Optimization (Deduplication)"

    [[ -f "$DEPLOY_PENDING" ]] && { log_warn "A deployment is currently pending — cannot optimize storage now. Complete or rollback the deployment first, then re-run --optimize"; set -e; return 0; }

    if is_mounted "$MOUNT_DIR"; then
        log_verbose "Cleaning up existing mount before optimization"
        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
    fi

    mkdir -p "$MOUNT_DIR"
    safe_mount "$ROOT_DEV" "$MOUNT_DIR" "subvolid=5" || { log_error "Could not mount root filesystem for deduplication — check ${ROOT_DEV}"; set -e; return 1; }
    # Bash's RETURN trap re-fires on every ANCESTOR function's return too, not
    # just this one's (live-confirmed elsewhere in this codebase: it crashed a
    # later, unrelated function's return referencing an out-of-scope local).
    # MOUNT_DIR is global here so this hasn't crashed, but a stale trap firing
    # mid-flow could still unmount it while a later phase is actively using it
    # for something else. Self-clear so it fires exactly once, here.
    trap 'safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true; trap - RETURN' RETURN

    if ! btrfs_subvol_exists "$MOUNT_DIR/@blue" || ! btrfs_subvol_exists "$MOUNT_DIR/@green"; then
        log_warn "Skipping deduplication (missing blue/green subvolumes)"
        set -e
        return 0
    fi

    command -v duperemove &>/dev/null || { log_error "duperemove not installed — install it to use --optimize"; set -e; return 1; }

    local -a targets=("$MOUNT_DIR/@blue" "$MOUNT_DIR/@green")
    while IFS= read -r backup; do
        [[ -n "$backup" ]] && targets+=("$MOUNT_DIR/${backup}")
    done < <(btrfs subvolume list "$MOUNT_DIR" 2>/dev/null | awk '$NF ~ /_backup_/ {print $NF}')

    echo ""
    log "=== Running Deduplication ==="
    log "Targets: ${targets[*]}"
    log "This may take several minutes..."
    echo ""

    if ! btrfs_subvol_exists "$MOUNT_DIR/@data"; then
        log_warn "@data subvolume missing — skipping hashfile, deduplication will proceed without cache"
    fi
    local dedupe_start
    dedupe_start=$(date +%s)

    local dedupe_hashfile_opts=()
    btrfs_subvol_exists "$MOUNT_DIR/@data" && \
        dedupe_hashfile_opts=(--hashfile="$MOUNT_DIR/@data/.dedupe.db")

    duperemove -dhr --skip-zeroes --dedupe-options=same,partial -b 128K --batchsize=256 \
        --io-threads="$(nproc)" --cpu-threads="$(nproc)" \
        "${dedupe_hashfile_opts[@]}" "${targets[@]}"

    local dedupe_status=$?
    local dedupe_duration
    dedupe_duration=$(( $(date +%s) - dedupe_start ))

    echo ""
    if [[ $dedupe_status -eq 0 ]]; then
        log_success "Deduplication completed in $(format_duration "$dedupe_duration")"
    else
        log_warn "Deduplication completed with warnings (exit: $dedupe_status)"
    fi

    echo ""
    log "=== Post-Deduplication Results ==="
    local -a check_subvols=(blue green data swap)
    for subvol in "${check_subvols[@]}"; do
        local path="$MOUNT_DIR/@${subvol}"
        [[ -d "$path" ]] || continue
        echo ""
        log "@${subvol}:"
        if command -v compsize &>/dev/null; then
            compsize -x "$path" || log_warn "compsize failed"
        else
            btrfs filesystem du -s "$path" || log_warn "btrfs du failed"
        fi
    done

    echo ""
    log "Final Filesystem Usage:"
    btrfs filesystem df "$MOUNT_DIR" 2>/dev/null | sed 's/^/  /' || log_warn "Failed to get usage"

    echo ""
    set -e
    return 0
}

#####################################
### Chroot Management             ###
#####################################

prepare_chroot() {
    local slot="$1"
    validate_nonempty "$slot" "slot"
    log_verbose "Preparing chroot: @${slot}"

    mkdir -p "$MOUNT_DIR"
    safe_mount "$ROOT_DEV" "$MOUNT_DIR" "subvol=@${slot}"

    mkdir -p "$MOUNT_DIR/boot/efi"
    if mountpoint -q /boot/efi; then
        log_verbose "ESP already mounted — bind-mounting into chroot"
        run_cmd mount --bind /boot/efi "$MOUNT_DIR/boot/efi"
        # Host mounts are shared by default (systemd boots / as shared), so
        # a plain bind stays shared: cleanup's recursive unmount would then
        # propagate to the HOST and tear down live mounts (observed live:
        # /sys/fs/cgroup vanished during chroot teardown, after which no
        # new cgroup/scope/service could start until reboot). Use rslave to
        # receive host mounts but NOT propagate unmounts back to host.
        run_cmd mount --make-rslave "$MOUNT_DIR/boot/efi"
    else
        log_verbose "Mounting ESP (LABEL=shani_boot) into chroot"
        safe_mount "LABEL=shani_boot" "$MOUNT_DIR/boot/efi" "defaults"
    fi
    # cleanup_chroot() unconditionally unmounts $MOUNT_DIR/boot/efi in either
    # case above, and that's correct regardless of which branch ran: a bind
    # mount's target can be unmounted without ever touching its source, so
    # there's no distinct "was this a bind mount" state cleanup needs to
    # track here.

    for dir in "${CHROOT_STATIC_DIRS[@]}"; do
        mkdir -p "$MOUNT_DIR/$dir"
        run_cmd mount --bind "/$dir" "$MOUNT_DIR/$dir"
        run_cmd mount --make-rslave "$MOUNT_DIR/$dir"
    done

    for d in "${CHROOT_BIND_DIRS[@]}"; do
        mkdir -p "$MOUNT_DIR$d"
        run_cmd mount --rbind "$d" "$MOUNT_DIR$d"
        run_cmd mount --make-rslave "$MOUNT_DIR$d"
    done

    if [[ -d /sys/firmware/efi/efivars ]]; then
        mkdir -p "$MOUNT_DIR/sys/firmware/efi/efivars"
        run_cmd mount --rbind /sys/firmware/efi/efivars "$MOUNT_DIR/sys/firmware/efi/efivars"
        run_cmd mount --make-rslave "$MOUNT_DIR/sys/firmware/efi/efivars"
    fi
}

cleanup_chroot() {
    log_verbose "Cleaning chroot"
    set +e

    [[ -d "$MOUNT_DIR/sys/firmware/efi/efivars" ]] && safe_umount "$MOUNT_DIR/sys/firmware/efi/efivars"

    # Explicitly unmount /sys/fs/cgroup FIRST to avoid propagation to host.
    # Even with --make-rprivate, recursive lazy unmount of /sys can race with
    # systemd's cgroup management and tear down the host's cgroup hierarchy
    # (observed live: /sys/fs/cgroup vanished, no new scopes/services could start).
    if mountpoint -q "$MOUNT_DIR/sys/fs/cgroup" 2>/dev/null; then
        safe_umount "$MOUNT_DIR/sys/fs/cgroup" || umount -l "$MOUNT_DIR/sys/fs/cgroup" 2>/dev/null || true
    fi

    # Unmount bind dirs in reverse order to handle nested mounts correctly
    local -a bind_reversed=()
    for d in "${CHROOT_BIND_DIRS[@]}"; do bind_reversed=("$d" "${bind_reversed[@]}"); done
    for d in "${bind_reversed[@]}"; do safe_umount "$MOUNT_DIR$d" || umount -R -l "$MOUNT_DIR$d" 2>/dev/null || true; done
    # Unmount static dirs in reverse order
    local -a static_reversed=()
    for d in "${CHROOT_STATIC_DIRS[@]}"; do static_reversed=("$d" "${static_reversed[@]}"); done
    for d in "${static_reversed[@]}"; do safe_umount "$MOUNT_DIR/$d" || umount -R -l "$MOUNT_DIR/$d" 2>/dev/null || true; done
    safe_umount "$MOUNT_DIR/boot/efi"
    safe_umount "$MOUNT_DIR"

    set -e
    return 0
}

generate_uki() {
    local slot="$1"
    log_section "UKI Generation"
    [[ -x "$GENEFI_SCRIPT" ]] || die "gen-efi script not found at ${GENEFI_SCRIPT} — cannot generate boot image"

    log_verbose "Preparing chroot environment for @${slot}..."
    prepare_chroot "$slot"
    # Use RETURN-only trap for cleanup_chroot so the caller's EXIT trap
    # (restore_candidate, armed by finalize_update/deploy_update) is never
    # overwritten. Arming EXIT here would silently replace it with cleanup_chroot,
    # causing restore_candidate to never fire on UKI failure.
    # Also self-clear: a RETURN trap re-fires on every ANCESTOR function's
    # return too, not just this one's, until cleared (live-confirmed
    # elsewhere in this codebase) — without this, cleanup_chroot would rerun
    # on every later function return for the rest of the script.
    trap 'cleanup_chroot; trap - RETURN' RETURN
    # Can this slot's own image bless a counted boot? Only an image whose
    # shani-deploy ships bless-boot's ESP mount and the drop-in that steps
    # systemd's own blesser aside (2026-11-19). finalize_boot_entries turns boot
    # counting on ("uki" entry) only then: a self-updated shani-deploy can deploy
    # an OLDER image, and counting a slot that cannot be blessed would use up its
    # tries over three good boots and fall back from a working update. Measured:
    # a counted boot of a 2026-09 image failed systemd-bless-boot.service.
    BLESS_READY_SLOT=""
    [[ -f "$MOUNT_DIR/usr/lib/systemd/system/systemd-bless-boot.service.d/10-shani.conf" ]] \
        && BLESS_READY_SLOT="$slot"

    [[ "${DRY_RUN}" == "yes" ]] && return 0

    # Inject gen-efi into the chroot so the candidate image always runs a
    # known-good version, regardless of what was baked into the image.
    # With --update-genefi: download fresh from upstream directly into the chroot.
    # Otherwise: copy the host's installed copy into the chroot.
    # The chroot root is a ro btrfs subvolume — remount rw for the injection
    # only, then restore ro immediately after. The chroot copy is transient.
    local chroot_genefi="$MOUNT_DIR${GENEFI_SCRIPT}"
    local injected=0
    local tmp_genefi=""
    if [[ "${UPDATE_GENEFI:-no}" == "yes" ]]; then
        tmp_genefi=$(mktemp /run/shanios-genefi-update.XXXXXX)
        local tmp_genefi_sha="${tmp_genefi}.sha256"
        local tmp_genefi_asc="${tmp_genefi}.asc"
        log "Downloading gen-efi from upstream for chroot injection..."
        # Same trust boundary as the OS image and self-update paths: this is
        # code that will run as root inside the chroot to sign the boot
        # image, so it gets the SAME SHA256 + GPG verification (signed with
        # $GPG_KEY_ID) before it is ever injected — any failure falls closed
        # to the host's already-trusted copy of gen-efi.sh.
        if download_file "$GENEFI_SCRIPT_URL" "$tmp_genefi" 1 && \
           download_file "${GENEFI_SCRIPT_URL}.sha256" "$tmp_genefi_sha" 1 && \
           download_file "${GENEFI_SCRIPT_URL}.asc" "$tmp_genefi_asc" 1 && \
           verify_sha256 "$tmp_genefi" "$tmp_genefi_sha" && \
           verify_gpg "$tmp_genefi" "$tmp_genefi_asc" && \
           grep -q "#!/bin/bash" "$tmp_genefi" && \
           grep -q "generate_uki\|generate_cmdline" "$tmp_genefi"; then
            injected=1
        else
            log_warn "gen-efi: downloaded copy failed SHA256/GPG verification or sanity check — falling back to host copy"
            rm -f "$tmp_genefi"; tmp_genefi=""
        fi
        rm -f "$tmp_genefi_sha" "$tmp_genefi_asc"
    fi

    btrfs property set -f -ts "$MOUNT_DIR" ro false 2>/dev/null \
        || log_warn "Could not set chroot subvolume rw — gen-efi injection may fail"
    mkdir -p "$(dirname "$chroot_genefi")"
    if (( injected )) && [[ -n "$tmp_genefi" ]]; then
        cp -f "$tmp_genefi" "$chroot_genefi" \
            && log "gen-efi: upstream version injected into chroot" \
            || { log_warn "gen-efi: failed to install downloaded copy — falling back to host copy"; injected=0; }
        rm -f "$tmp_genefi"
    fi
    if (( ! injected )); then
        cp -f "$GENEFI_SCRIPT" "$chroot_genefi" \
            || log_warn "Could not inject host gen-efi into chroot — using image copy"
    fi
    chmod +x "$chroot_genefi" 2>/dev/null || true
    btrfs property set -f -ts "$MOUNT_DIR" ro true 2>/dev/null \
        || log_warn "Could not restore chroot subvolume to ro after gen-efi injection"

    log "Generating unified kernel image (UKI) for @${slot}..."
    local result=0
    if chroot "$MOUNT_DIR" "$GENEFI_SCRIPT" configure "$slot"; then
        log_success "UKI generated successfully for @${slot}"
    else
        log_error "UKI generation failed for @${slot}"
        result=1
    fi

    return $result
}

# _uki_entry_key ESP — the Type #1 key a boot entry uses to point at a UKI.
#
# "uki" when every systemd-boot binary on the ESP is 258 or newer (258 added the
# key), else "efi". It matters for boot counting: systemd-boot only counts tries
# for LOADER_LINUX / LOADER_UKI / LOADER_TYPE2_UKI entries, and an entry written
# with "efi" is LOADER_LINUX_EFI, so its +3-0 counter is never decremented and
# LoaderBootCountPath is never set (systemd/systemd#40405 - the cause, measured
# by its reporter and confirmed by the boot-count probe on systemd 262-1:
# LoaderBootCountPath ABSENT for a booted shanios-blue+3-0.conf with "efi").
# Ananta OS, which writes "uki", measured counting working on 262.2. An older
# systemd-boot does not know "uki" at all - an entry with only that key would
# not boot - hence "efi" whenever the version cannot be read or is older.
_uki_entry_key() {
    local v
    v=$(_esp_sdboot_major "$1")
    if (( v >= 258 )); then echo uki; else echo efi; fi
}

# _esp_sdboot_major ESP — the oldest major version among the systemd-boot
# binaries on the ESP (the one shim chains, EFI/BOOT/grubx64.efi, and a
# bootctl-installed EFI/systemd/systemd-bootx64.efi), read from the
# "#### LoaderInfo: systemd-boot NNN" string every build carries. 0 when none is
# there or one cannot be read, so every caller keeps the old behaviour.
_esp_sdboot_major() {
    local esp="$1" f v min=""
    for f in "$esp/EFI/BOOT/grubx64.efi" "$esp/EFI/systemd/systemd-bootx64.efi"; do
        [[ -f "$f" ]] || continue
        v=$(grep -a -o -m1 '#### LoaderInfo: systemd-boot [0-9]*' "$f" 2>/dev/null | head -1 | grep -o '[0-9]*$' || true)
        [[ -n "$v" ]] || { echo 0; return; }
        [[ -z "$min" || "$v" -lt "$min" ]] && min="$v"
    done
    echo "${min:-0}"
}

finalize_boot_entries() {
    local active_slot="$1"
    local candidate_slot="$2"
    # Whether the candidate should get boot-counting tries.
    # Pass "no-tries" as third arg for rollback/restore paths where both
    # slots are already known-good and no automatic fallback is wanted.
    local use_tries="${3:-yes}"
    local esp_mounted=0

    if ! mountpoint -q "$ESP" 2>/dev/null; then
        log "ESP not mounted at ${ESP} — mounting temporarily to update boot entries..."
        if mount LABEL=shani_boot "$ESP" 2>/dev/null; then
            esp_mounted=1
        else
            log_error "Could not mount ESP — boot entries not updated. The system may not boot correctly after reboot."
            return 1
        fi
    fi

    mkdir -p "$ESP/loader/entries"
    local entry_key active_key
    entry_key=$(_uki_entry_key "$ESP")
    active_key="$entry_key"
    # The counted (+3-0) entry gets "uki" - boot counting - only when its image
    # can bless a good boot (generate_uki sets BLESS_READY_SLOT); else "efi",
    # which systemd-boot does not count: the behaviour before 2026-11-19.
    if [[ "$use_tries" == "yes" && "$entry_key" == "uki" && "${BLESS_READY_SLOT:-}" != "$active_slot" ]]; then
        active_key="efi"
        log "@${active_slot}'s image cannot bless a counted boot yet - its entry is not counted ('efi' key)"
    fi
    log "Boot entries use the '${active_key}'/'${entry_key}' keys (systemd-boot on the ESP)"

    # Default slot — the new unproven slot being set as the next boot target.
    # Gets +3-0 boot-count tries on normal deploy so systemd-boot automatically
    # falls back to the fallback entry if it fails to reach multi-user.target.
    # bless-boot calls 'bootctl set-good' once the session is healthy, which
    # renames the file from +3-0 → +3-3 (done == left) and stops counting.
    # On rollback/restore both slots are known-good so no tries are needed.
    local active_filename active_conf
    if [[ "$use_tries" == "yes" ]]; then
        # UPDATE 2026-11-19: the counter works once the entry uses the "uki" key
        # (_uki_entry_key). #40405's cause is the "efi" key: systemd-boot does
        # not count LOADER_LINUX_EFI entries. Measured in a firmware boot of a
        # plasma install on systemd 262-1 (shani-testbed
        # boot-probes/boot-counting.sh): "efi" -> LoaderBootCountPath absent,
        # entry stays +3-0; "uki" -> entry renamed +3-0 -> +2-1 and
        # LoaderBootCountPath set. bless-boot.service now mounts the ESP itself
        # and seals the entry (plain name) once mark-boot-success wrote
        # /data/boot-ok - which, on a trial boot, waits for the login screen
        # (shani-desktop-health). A sealed, proven entry has no counter, so the
        # dracut hook no longer treats it as an unproven candidate - its guard
        # was written for exactly that. The 2026-10-18 record below describes
        # the "efi" entries, which a systemd-boot older than 258 still gets.
        #
        # +3-0 IS NOT A WORKING COUNTER ON THIS PLATFORM. Measured 2026-10-18 on
        # a real firmware boot of a machine whose ESP carried this exact suffix:
        #
        #   entries on ESP: shanios-blue.conf, shanios-green+3-0.conf
        #   booted:          rootflags=subvol=@green      <- the +3-0 entry
        #   LoaderBootCountPath: ABSENT
        #
        # systemd-boot does not decrement tries-left here (systemd/systemd#40405),
        # and LoaderBootCountPath - which systemd-bless-boot requires to seal the
        # entry, and which systemd-boot sets only for an entry booted WITH counting
        # in effect - is absent even for an entry that carries the counter. So the
        # counter is FROZEN: it never falls back, and bless-boot never runs.
        #
        # Every earlier measurement of this said "no counter present" because it
        # read a PLAIN entry, which told us nothing. This one booted the
        # counter-bearing entry and still shows nothing - that is the difference
        # between a real result and an absence that looks like one.
        #
        # **It is nevertheless load-bearing, as a MARKER.** The dracut pre-mount
        # hook's failover guard is precisely "the current default carries a tries
        # counter, which is exactly how a deploy marks an unproven candidate"
        # (shani-boot-failure-hook.sh). Removing this suffix would silently
        # disarm the hook - and the hook is currently the only recovery mechanism
        # observed to do anything. Read the suffix as "this slot is unproven",
        # NOT as "three tries remain", and do not remove it without changing that
        # guard in the same change.
        active_filename="${OS_NAME}-${active_slot}+3-0.conf"
    else
        active_filename="${OS_NAME}-${active_slot}.conf"
    fi
    active_conf="$ESP/loader/entries/${active_filename}"

    # Fallback slot — the old proven slot. No tries needed: if the new slot
    # exhausts its tries systemd-boot falls back to this entry unconditionally.
    local candidate_filename="${OS_NAME}-${candidate_slot}.conf"
    local candidate_conf="$ESP/loader/entries/${candidate_filename}"

    # Write each entry to a hidden tmp file in the same directory (same
    # filesystem as the final path, so `mv` is an atomic rename(2)), then mv
    # it into place, and only THEN remove any stale variant of that slot's
    # entry (old tries-suffixed leftovers, or a plain .conf orphaned when a
    # slot transitions from no-tries to tries). This ordering guarantees a
    # valid boot entry exists for BOTH slots at every instant — a crash
    # mid-write can, at worst, leave a harmless stray .tmp file (systemd-boot
    # skips dotfiles when scanning loader/entries) or an extra stale entry
    # around; it can never leave a slot with zero boot entries.
    local active_tmp="$ESP/loader/entries/.${active_filename}.tmp"
    cat > "$active_tmp" <<EOF
title   ${OS_NAME}-${active_slot} (Active)
${active_key}     /EFI/${OS_NAME}/${OS_NAME}-${active_slot}.efi
EOF
    mv -f "$active_tmp" "$active_conf" || {
        log_error "Could not write boot entry for @${active_slot} — boot entries left unchanged"
        rm -f "$active_tmp"
        [[ $esp_mounted -eq 1 ]] && umount "$ESP" 2>/dev/null
        return 1
    }

    local candidate_tmp="$ESP/loader/entries/.${candidate_filename}.tmp"
    cat > "$candidate_tmp" <<EOF
title   ${OS_NAME}-${candidate_slot} (Candidate)
${entry_key}     /EFI/${OS_NAME}/${OS_NAME}-${candidate_slot}.efi
EOF
    mv -f "$candidate_tmp" "$candidate_conf" || {
        log_error "Could not write boot entry for @${candidate_slot} — @${active_slot} entry already updated, candidate left on its previous entry"
        rm -f "$candidate_tmp"
        [[ $esp_mounted -eq 1 ]] && umount "$ESP" 2>/dev/null
        return 1
    }

    # Both new entries are now safely in place — clean up stale variants:
    # tries-suffixed files (+3-0, +3-3 etc.) left by previous deploys or
    # renamed by bless-boot/systemd-boot boot counting, and an orphaned plain
    # .conf left over from a slot's previous no-tries/tries state. Excludes
    # the filenames just written above.
    find "$ESP/loader/entries" -maxdepth 1 -name "${OS_NAME}-${active_slot}+*.conf" ! -name "$active_filename" -exec rm -f {} + 2>/dev/null || true
    if [[ "$active_filename" != "${OS_NAME}-${active_slot}.conf" ]]; then
        rm -f "$ESP/loader/entries/${OS_NAME}-${active_slot}.conf" 2>/dev/null || true
    fi
    find "$ESP/loader/entries" -maxdepth 1 -name "${OS_NAME}-${candidate_slot}+*.conf" -exec rm -f {} + 2>/dev/null || true

    # Use the base entry ID (without tries suffix) as the loader.conf default.
    # systemd-boot matches the "default" value against entry IDs, not filenames.
    # The entry ID is always the plain .conf name with tries suffix stripped —
    # i.e. shanios-blue+3-0.conf has ID shanios-blue.conf. Using the exact
    # filename (shanios-blue+3-0.conf) or a glob (shanios-blue+*.conf) will not
    # match because neither equals the ID. The base ID always resolves correctly
    # to the tries-suffixed file on disk regardless of how many boots have elapsed.
    local loader_default="${OS_NAME}-${active_slot}.conf"
    local loader_conf="$ESP/loader/loader.conf"
    if [[ -f "$loader_conf" ]]; then
        # NO `|| true` on the grep. The line below renames this file OVER the
        # live loader.conf, so a failed grep does not merely produce no output -
        # it commits a truncated (or empty) default over a working one, and the
        # machine boots whatever systemd-boot picks instead.
        #
        # This is a mid-deploy power cut made deterministic: the state a cut
        # between the truncate and the write leaves behind is exactly this file,
        # and nothing downstream ever noticed.
        #
        # Same directory for the temp, so the rename is atomic - the ESP holds
        # either the old loader.conf or the new one, never a partial one.
        if grep -v "^default " "$loader_conf" > "${loader_conf}.tmp"; then
            # The menu shows for 5 s on every boot, so the other slot or an
            # older entry can be picked by anyone. One build hid it
            # (menu-hidden); bring that back to 5 s. A timeout the owner chose
            # is any other value and is left alone.
            sed -i 's/^timeout menu-hidden$/timeout 5/' "${loader_conf}.tmp"
            echo "default ${loader_default}" >> "${loader_conf}.tmp"
            if ! mv -f "${loader_conf}.tmp" "$loader_conf"; then
                rm -f "${loader_conf}.tmp"
                log_warn "could not install the new loader.conf - the existing one is untouched"
            fi
        else
            rm -f "${loader_conf}.tmp"
            log_warn "could not stage the new loader.conf - the existing one is untouched"
        fi
    else
        printf 'default %s\ntimeout 5\nconsole-mode max\neditor 0\nauto-entries 0\nbeep 0\n' \
            "${loader_default}" > "$loader_conf"
    fi
    log_verbose "loader.conf default set to ${loader_default}"
    log "Boot default set to: @${active_slot} (${loader_default}) | Fallback: @${candidate_slot}"

    # Best-effort: also set the EFI variable so systemd-boot has two sources of
    # truth for the default entry. Suppressed entirely — failure is non-fatal and
    # must not affect the deployment result (EFI vars may be read-only, or the
    # ESP may not be writable via bootctl on all firmware).
    #
    # BUT set-default only writes LoaderEntryDefault, and systemd-boot's
    # config_select_default_entry() (boot.c) checks, in order, returning on the
    # FIRST match: LoaderEntrySysFail, LoaderEntryOneShot,
    # LoaderEntryPreferred, the saved entry, LoaderEntryDefault, and only then
    # `default` in loader.conf. LoaderEntryDefault is FIFTH.
    #
    # So on a machine where an earlier boot failed, LoaderEntrySysFail is still
    # set and still names the dead candidate: this function writes the correct
    # new default, the correct new default loses, and the machine boots the slot
    # that failed. Measured on real efivarfs, `bootctl set-default` is also NOT
    # enough on its own for the same reason the dracut hook's zero-byte write was
    # not: the fix has to clear the higher-precedence variables, and it has to
    # verify they are gone rather than trust an exit status (both the empty write
    # and `truncate -s 0` are silent no-ops on efivarfs - see
    # shani-testbed/boot-probes/efivar-proof.sh and shani-install-media's AGENTS.md).
    #
    # Cleared BEFORE the set-default, so the variable this function is about to
    # write is the only one that can decide the next boot.
    # Overridable so a test can point it at a scratch directory, exactly as the
    # dracut hook's SHANIOS_EFIVARS_DIR. It must NEVER point at a real efivarfs
    # in a test: this deletes three variables, and a systemd-boot host that lost
    # LoaderEntrySysFail mid-deploy would lose its own escape hatch. Only the
    # three names above are touched, so a GRUB host is unaffected by an
    # accidental run - which is also why one could go unnoticed.
    # Only the two that genuinely outrank `set-preferred` and are NOT set by it.
    #
    # LoaderEntryPreferred used to be in this list and must not be any more: it is
    # what `bootctl set-preferred` WRITES below, so clearing it and then setting
    # it in the same function would be two operations racing over one variable,
    # and clearing it after would undo the call entirely.
    local _efivarfs="${SHANIOS_EFIVARS_DIR:-/sys/firmware/efi/efivars}"
    local _efv _cleared_efv=() _survived_efv=()
    if [[ -d "$_efivarfs" ]]; then
        for _efv in LoaderEntrySysFail LoaderEntryOneShot; do
            local _f
            for _f in "$_efivarfs"/${_efv}-*; do
                [[ -e "$_f" ]] || continue
                # `chattr -i` FIRST, and this is not optional. Since the kernel's
                # "efi: Make efivarfs entries immutable by default" (ed8b0de,
                # 2016), every efivarfs node that is not on a small allowlist of
                # standardised variables is created S_IMMUTABLE - see
                # fs/efivarfs/inode.c:
                #
                #   inode->i_flags = is_removable ? 0 : S_IMMUTABLE;
                #
                # and unlinking an immutable inode is EPERM. systemd-boot's
                # LoaderEntry* variables are vendor-specific, so they are
                # immutable. Measured on real efivarfs in a real firmware boot,
                # same invocation and same uid/capabilities:
                #
                #   ConOut-8BE4DF61-...         rm -f -> rc 0, GONE
                #   LoaderEntryDefault-4a67b082-...  lsattr -> ----i-----
                #                                   rm -f -> EPERM, survives
                #                                   chattr -i + rm -f -> REMOVED
                #
                # So without this line the clearing below is a guaranteed no-op,
                # and `bootctl set-default` then writes LoaderEntryDefault into
                # a store whose higher-precedence variables were never removed -
                # the deploy reports success and the machine boots the slot that
                # already failed. `chattr` is in this repo's package deps; the
                # identical fix is applied to the dracut pre-mount hook.
                chattr -i "$_f" 2>/dev/null || true
                rm -f "$_f" 2>/dev/null
                if [[ -e "$_f" ]]; then
                    _survived_efv+=("${_efv}")
                else
                    _cleared_efv+=("$_efv")
                fi
            done
        done
    fi
    [[ ${#_cleared_efv[@]} -gt 0 ]] && log_verbose "Cleared stale EFI variables that outrank the default: ${_cleared_efv[*]}"
    # The failure case needs saying out loud. The block above VERIFIES that the
    # node is gone and then, before this line, threw the failure away: it only
    # reported when something had been cleared, so a total no-op printed nothing
    # and exited 0. A deploy that cannot clear the outranking variables still
    # says "Boot default set to: @..." - the exact silent-fails-open shape this
    # repo's AGENTS.md keeps finding, and it is what made the zero-byte-write bug
    # invisible for a day.
    if [[ ${#_survived_efv[@]} -gt 0 ]]; then
        log_error "Could not clear EFI variable(s) that outrank loader.conf: ${_survived_efv[*]}"
        log_error "These persist across reboots and systemd-boot reads them BEFORE loader.conf's default."
        log_error "The boot default written below may be ignored — this machine can boot the wrong slot."
        log_error "Fix on the host: lsattr \${_efivarfs}/LoaderEntry*   then   chattr -i <node> && rm <node>"
    fi
    # `set-preferred` FIRST, and it is the important call here.
    #
    # bootctl has four verbs and all four are the same function - `verb_set_efivar`
    # - which writes exactly one variable and clears nothing. So "let bootctl do
    # it" was never available for the clearing, but it IS available for the
    # setting, and this verb is the one that was being missed:
    #
    #   bootctl(1): "set-preferred ID - like set-default, but is aware of boot
    #                assessment and will skip boot entries that have their
    #                tries-left counter set to zero"
    #
    # Boot Loader Interface spec, on why that matters:
    #
    #   LoaderEntryDefault   - "This IGNORES boot assessment and can select boot
    #                          entries that have been marked as bad"
    #   LoaderEntryPreferred - "takes boot assessment into account by NOT
    #                          selecting boot entries that have been marked bad"
    #
    # and boot_entries_select_default()'s order is OneShot -> Preferred ->
    # Default -> loader.conf preferred -> loader.conf default -> first entry.
    #
    # So `set-default` (used alone until now) is FIFTH and explicitly bypasses
    # boot assessment - it can name the very entry the counter marked bad. This
    # call writes the THIRD, which outranks it AND respects the assessment.
    #
    # `set-default` is kept below as well: `set-preferred` is newer than some
    # loaders, and Default is what the dracut pre-mount hook's loader.conf
    # rewrite is ultimately fighting. Setting both is belt and braces, and
    # Preferred being set is what makes the pair correct rather than merely
    # consistent.
    #
    # Order matters and is the whole point: the clearing above must run BEFORE
    # this, and LoaderEntryPreferred must NOT be in the clearing list, or the
    # two would fight over one variable.
    local _preferred_ok=0
    if bootctl set-preferred "${loader_default}" 2>/dev/null; then
        _preferred_ok=1
        log_verbose "bootctl set-preferred ${loader_default} (3rd priority, honours boot assessment)"
    else
        # Not fatal on its own - set-default and loader.conf both still follow -
        # but it is the difference between a default that respects the tries
        # counter and one that overrides it, so it is worth saying.
        log_warn "bootctl set-preferred failed - falling back to set-default, which IGNORES boot assessment"
    fi
    # CORRECTION 2026-11-19: Preferred alone does not give a fallback. When it
    # skips an exhausted entry, selection moves on to Default - which ignores
    # boot assessment - and if Default names the SAME entry, that entry is
    # chosen again, forever. Measured in firmware boots, systemd 262-1, blue at
    # +0-3 (shani-testbed boot-probes/boot-counting.sh arm-exhausted):
    #   Preferred=blue  Default=green  -> booted @green
    #   Preferred=blue  Default=blue   -> booted @blue again (+0-3 -> +0-4)
    # So on a trial deploy Default names the FALLBACK slot: Preferred picks the
    # new slot while it has tries left or once it is sealed, Default takes over
    # when its tries are used up. Only with a systemd-boot that knows Preferred
    # (>= 260, which added it) and only when set-preferred succeeded - a loader
    # reading Default alone would boot the OLD slot straight away.
    local _default_entry="${loader_default}"
    if [[ "$use_tries" == "yes" && "$active_key" == "uki" && $_preferred_ok -eq 1 ]] && (( $(_esp_sdboot_major "$ESP") >= 260 )); then
        _default_entry="${candidate_filename}"
        log_verbose "bootctl set-default ${_default_entry} (taken once ${loader_default} has no tries left)"
    fi
    bootctl set-default "${_default_entry}" &>/dev/null || true

    if [[ $esp_mounted -eq 1 ]]; then
        umount "$ESP" 2>/dev/null || log_warn "Could not unmount ESP"
    fi
}

#####################################
### Rollback                      ###
#####################################

restore_candidate() {
    trap - ERR EXIT
    set +e

    # Guard: if /dev is gone we're in a broken chroot or degraded environment.
    # btrfs and mount will fail — bail immediately to prevent further damage.
    if [[ ! -c /dev/null ]]; then
        echo "[FATAL] restore_candidate: environment degraded (/dev unavailable), aborting" >&2
        exit 1
    fi

    log_error "An error occurred during deployment — initiating emergency rollback to restore a clean state"

    if [[ -z "${CANDIDATE_SLOT:-}" ]]; then
        log_warn "CANDIDATE_SLOT unknown — deriving from booted slot"
        local _booted
        _booted=$(get_booted_subvol)
        if [[ "$_booted" == "blue" ]]; then
            CANDIDATE_SLOT="green"
        elif [[ "$_booted" == "green" ]]; then
            CANDIDATE_SLOT="blue"
        else
            log_error "Cannot determine booted slot — aborting emergency rollback. Check btrfs subvolumes manually."
            _umount_tree "$MOUNT_DIR" || true
            rm -f "$DEPLOY_PENDING" 2>/dev/null
            exit 1
        fi
        log "Derived candidate slot: @${CANDIDATE_SLOT}"
    fi

    mkdir -p "$MOUNT_DIR" 2>/dev/null
    _umount_tree "$MOUNT_DIR" || true
    if is_mounted "$MOUNT_DIR"; then
        # Mounting subvolid=5 on top would hide a still-mounted slot, and
        # deleting that slot below would leave it undeletable (and
        # `subvolume sync` waiting on it). Stop before touching anything.
        log_error "Cannot unmount ${MOUNT_DIR} — aborting emergency rollback without touching any subvolume"
        findmnt -R "$MOUNT_DIR" 2>/dev/null | head -20 >&2 || true
        rm -f "$DEPLOY_PENDING" 2>/dev/null
        exit 1
    fi
    mount -o subvolid=5 "$ROOT_DEV" "$MOUNT_DIR" 2>/dev/null || \
        log_warn "Failed to mount subvolid=5 — slot file writes may fail"

    # Capture booted slot once — used for safety checks and slot markers below.
    local rc_booted
    rc_booted=$(get_booted_subvol 2>/dev/null || echo "")

    # If BACKUP_NAME not set, search disk for most recent backup
    if [[ -z "${BACKUP_NAME:-}" ]]; then
        local found
        found=$(btrfs subvolume list "$MOUNT_DIR" 2>/dev/null | \
            awk -v s="${CANDIDATE_SLOT}_backup_" '$NF ~ s {print $NF}' | sort | tail -1)
        BACKUP_NAME="${found#@}"
        if [[ -n "$BACKUP_NAME" ]]; then
            log "Found backup on disk: @${BACKUP_NAME}"
        else
            log_warn "No backup found on disk for @${CANDIDATE_SLOT}"
        fi
    fi

    # _rc_slot: the slot that remains active (booted). Used for slot markers,
    # boot entries, and EFI fallback copy. Guard against both being empty.
    local _rc_slot="${CURRENT_SLOT:-${rc_booted}}"
    [[ -z "$_rc_slot" ]] && _rc_slot="$rc_booted"
    local _restore_ok=0
    local _efi_ok=0

    # Helper: clean up temp_update subvolumes. Called from every path that
    # holds $MOUNT_DIR mounted at subvolid=5 before unmounting.
    _rc_cleanup_temp() {
        btrfs_subvol_exists "$MOUNT_DIR/temp_update/shanios_base" && \
            btrfs_subvolume_delete_safe "$MOUNT_DIR/temp_update/shanios_base" || true
        btrfs_subvol_exists "$MOUNT_DIR/temp_update" && \
            btrfs_subvolume_delete_safe "$MOUNT_DIR/temp_update" || true
        btrfs_sync "$MOUNT_DIR"
    }

    if [[ -n "$BACKUP_NAME" ]] && btrfs_subvol_exists "$MOUNT_DIR/@${BACKUP_NAME}"; then

        if [[ "${CANDIDATE_MODIFIED:-no}" != "yes" ]]; then
            # @CANDIDATE_SLOT was never touched — subvolume and EFI are already
            # correct. Delete the identical backup and temp_update, write markers.
            log "Skipping subvolume restore — @${CANDIDATE_SLOT} was not modified (backup is identical)"
            _rc_cleanup_temp
            btrfs property set -f -ts "$MOUNT_DIR/@${BACKUP_NAME}" ro false 2>/dev/null || true
            btrfs_subvolume_delete_safe "$MOUNT_DIR/@${BACKUP_NAME}" && \
                log "Deleted unused backup @${BACKUP_NAME} (candidate was not modified)"
            echo "$_rc_slot"       > "$MOUNT_DIR/@data/current-slot"  2>/dev/null || log_warn "Failed to write current-slot"
            echo "$CANDIDATE_SLOT" > "$MOUNT_DIR/@data/previous-slot" 2>/dev/null || log_warn "Failed to write previous-slot"
            _restore_ok=1
            _efi_ok=1  # candidate was never touched — EFI is already correct

        elif [[ "$CANDIDATE_SLOT" == "$rc_booted" ]]; then
            # Candidate is the booted slot — must not touch it. Write markers
            # to reflect current reality; EFI and subvolume are intact.
            log_warn "Refusing to touch @${CANDIDATE_SLOT} — it is the currently booted slot"
            log_warn "Skipping subvolume restore, booted system is intact"
            _rc_cleanup_temp
            echo "$_rc_slot"       > "$MOUNT_DIR/@data/current-slot"  2>/dev/null || log_warn "Failed to write current-slot"
            echo "$CANDIDATE_SLOT" > "$MOUNT_DIR/@data/previous-slot" 2>/dev/null || log_warn "Failed to write previous-slot"
            _restore_ok=1
            _efi_ok=1  # booted slot is intact — EFI is already correct

        else
            log "Restoring @${CANDIDATE_SLOT} from backup @${BACKUP_NAME}..."
            if btrfs_subvol_exists "$MOUNT_DIR/@${CANDIDATE_SLOT}"; then
                btrfs property set -f -ts "$MOUNT_DIR/@${CANDIDATE_SLOT}" ro false 2>/dev/null
                btrfs_subvolume_delete_safe "$MOUNT_DIR/@${CANDIDATE_SLOT}"
            else
                log_warn "@${CANDIDATE_SLOT} does not exist, restoring directly from backup without delete"
            fi
            if btrfs subvolume snapshot "$MOUNT_DIR/@${BACKUP_NAME}" "$MOUNT_DIR/@${CANDIDATE_SLOT}" 2>/dev/null; then
                log_success "Restored @${CANDIDATE_SLOT} from @${BACKUP_NAME}"
                btrfs property set -f -ts "$MOUNT_DIR/@${CANDIDATE_SLOT}" ro true 2>/dev/null
                _restore_ok=1
            else
                log_error "Subvolume restore failed — @${CANDIDATE_SLOT} may be in an inconsistent state"
            fi

            if (( _restore_ok )); then
                echo "$_rc_slot"       > "$MOUNT_DIR/@data/current-slot"  2>/dev/null || log_warn "Failed to write current-slot"
                echo "$CANDIDATE_SLOT" > "$MOUNT_DIR/@data/previous-slot" 2>/dev/null || log_warn "Failed to write previous-slot"
                _rc_cleanup_temp
                _umount_tree "$MOUNT_DIR" || true
                if generate_uki "$CANDIDATE_SLOT"; then
                    log "UKI regenerated for @${CANDIDATE_SLOT} from restored subvolume"
                    _efi_ok=1
                else
                    # generate_uki writes to a .tmp file and only mv into place on success.
                    # A failure here means the existing EFI on ESP was NOT modified — it
                    # still matches the restored subvolume (the pre-deploy state).
                    log_warn "UKI regeneration failed — existing EFI on ESP was not modified and still matches @${CANDIDATE_SLOT}"
                    _efi_ok=1
                fi
            else
                _rc_cleanup_temp
            fi
        fi

    else
        log_error "No backup available for @${CANDIDATE_SLOT} — snapshotting @${CURRENT_SLOT} as fallback"
        if [[ -n "${CURRENT_SLOT:-}" && "$CANDIDATE_SLOT" != "$rc_booted" ]] && \
           btrfs_subvol_exists "$MOUNT_DIR/@${CURRENT_SLOT}"; then
            if btrfs_subvol_exists "$MOUNT_DIR/@${CANDIDATE_SLOT}"; then
                btrfs property set -f -ts "$MOUNT_DIR/@${CANDIDATE_SLOT}" ro false 2>/dev/null
                btrfs_subvolume_delete_safe "$MOUNT_DIR/@${CANDIDATE_SLOT}" || true
            fi
            if btrfs subvolume snapshot "$MOUNT_DIR/@${CURRENT_SLOT}" "$MOUNT_DIR/@${CANDIDATE_SLOT}" 2>/dev/null; then
                btrfs property set -f -ts "$MOUNT_DIR/@${CANDIDATE_SLOT}" ro true 2>/dev/null
                log "Snapshotted @${CURRENT_SLOT} → @${CANDIDATE_SLOT}"
                _restore_ok=1
            else
                log_warn "Snapshot failed — @${CANDIDATE_SLOT} may be inconsistent"
            fi

            if (( _restore_ok )); then
                echo "$_rc_slot"       > "$MOUNT_DIR/@data/current-slot"  2>/dev/null || log_warn "Failed to write current-slot"
                echo "$CANDIDATE_SLOT" > "$MOUNT_DIR/@data/previous-slot" 2>/dev/null || log_warn "Failed to write previous-slot"
                _rc_cleanup_temp
                _umount_tree "$MOUNT_DIR" || true
                if generate_uki "$CANDIDATE_SLOT"; then
                    log "UKI generated for @${CANDIDATE_SLOT} — both slots consistent"
                    _efi_ok=1
                else
                    log_warn "UKI generation failed — attempting to copy @${CURRENT_SLOT} UKI as fallback"
                    if cp "$ESP/EFI/${OS_NAME}/${OS_NAME}-${CURRENT_SLOT}.efi" \
                          "$ESP/EFI/${OS_NAME}/${OS_NAME}-${CANDIDATE_SLOT}.efi" 2>/dev/null; then
                        log_warn "Fallback EFI copy succeeded — @${CANDIDATE_SLOT} will boot with @${CURRENT_SLOT} kernel until next deploy"
                        _efi_ok=1
                    else
                        log_error "EFI restore failed — @${CANDIDATE_SLOT} subvolume is restored but its EFI is broken"
                        log_error "DO NOT reboot into @${CANDIDATE_SLOT} — run: shani-deploy --rollback"
                    fi
                fi
            else
                _rc_cleanup_temp
            fi
        else
            _rc_cleanup_temp
            log_error "Cannot restore @${CANDIDATE_SLOT} — no backup and cannot safely snapshot. System remains on @${CURRENT_SLOT:-booted slot}. Run --rollback after next reboot to clean up."
        fi
    fi

    is_mounted "$MOUNT_DIR" && btrfs_sync "$MOUNT_DIR"
    _umount_tree "$MOUNT_DIR" || true
    rm -f "$DEPLOY_PENDING" 2>/dev/null
    rm -f "$REBOOT_NEEDED_FILE" 2>/dev/null || true
    rm -f "$BOOT_FAILURE_FILE" "${BOOT_FAILURE_FILE}.acked" "$BOOT_HARD_FAILURE_FILE" 2>/dev/null || true

    # Update boot entries only when the candidate slot was actually restored
    # and is not the currently booted slot (which would invert the entry roles).
    if (( _restore_ok )) && [[ "$CANDIDATE_SLOT" != "$rc_booted" ]]; then
        if ! (( _efi_ok )); then
            log_error "WARNING: @${CANDIDATE_SLOT} subvolume restored but EFI could not be fixed"
            log_error "Boot entries will keep @${_rc_slot} as default — DO NOT select @${CANDIDATE_SLOT} at boot"
            log_error "Fix: after reboot run: shani-deploy --rollback"
        fi
        finalize_boot_entries "${_rc_slot}" "$CANDIDATE_SLOT" "no-tries" || \
            log_warn "Could not update boot entries — you may need to set the default boot slot manually"
    elif ! (( _restore_ok )); then
        log_warn "Subvolume restore did not complete — skipping boot entry update"
    fi

    log_error "Emergency rollback complete — system remains on @${CURRENT_SLOT:-${rc_booted}}"
    log_error "Please reboot to ensure a clean system state"
    exit 1
}
# NOTE: restore_candidate ERR trap is armed inside deploy_update() immediately
# after the backup snapshot succeeds — the first point where CANDIDATE_SLOT and
# BACKUP_NAME are both set and there is something real to roll back.
# Do NOT arm it here at global scope: it would fire on invalid arguments,
# check_root failures, and every other early die() before validate_boot() runs.

# Same-slot failure recovery: the booted slot itself never confirmed a
# healthy boot in time (recorded in /data/boot_failure or .acked as the
# SAME slot we're currently running) — no bootloader-level fallback ever
# occurred, so there is no sibling backup to "repair from"; the booted
# slot's own filesystem state may be perfectly fine, it just missed the
# health-confirmation window. Distinct from rollback_system()'s normal
# path below, which always keeps the booted slot as default and repairs
# the OTHER slot from a backup — that assumption is correct for a genuine
# confirmed fallback, but would restore the healthy, untouched sibling
# while leaving the actually-struggling booted slot untouched and still
# the default if applied to a same-slot failure (see AGENTS.md's
# known-issues entry for the full incident this fixes).
#
# The right recovery here is switching the DEFAULT boot target to the
# sibling slot (the last-known-good state) without touching either slot's
# subvolume data at all — no snapshot, no delete, nothing that assumes
# which slot is actually broken.
switch_to_sibling_slot() {
    local booted="$1" reason="${2:-same-slot-failure}"
    local sibling
    if [[ "$booted" == "blue" ]]; then
        sibling="green"
    else
        sibling="blue"
    fi

    log_warn "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    if [[ "$reason" == go-back ]]; then
        log_warn "  ROLLBACK TO THE PREVIOUS SYSTEM"
        log_warn "  @${booted} is the newer system; @${sibling} is the one"
        log_warn "  you updated from. Making @${sibling} the default again."
    else
        log_warn "  SAME-SLOT FAILURE RECOVERY"
        log_warn "  @${booted} did not confirm a healthy boot in time and"
        log_warn "  no automatic bootloader-level fallback occurred."
        log_warn "  Switching the default boot target to @${sibling}."
    fi
    log_warn "  @${booted}'s data is NOT being touched or repaired —"
    log_warn "  only the boot-entry default changes."
    log_warn "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    if ! btrfs_subvol_exists "$MOUNT_DIR/@${sibling}"; then
        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
        die "SAFETY ABORT: sibling slot @${sibling} does not exist — cannot switch to it. Manual investigation required."
    fi

    finalize_boot_entries "$sibling" "$booted" "no-tries" || {
        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
        die "Could not update boot entries — @${booted} remains the default. Investigate ESP mount/write access before retrying."
    }
    echo "$sibling" > "$MOUNT_DIR/@data/current-slot"
    echo "$booted"  > "$MOUNT_DIR/@data/previous-slot"
    btrfs_sync "$MOUNT_DIR"
    safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true

    rm -f "$REBOOT_NEEDED_FILE" 2>/dev/null || true
    rm -f "$BOOT_FAILURE_FILE" "${BOOT_FAILURE_FILE}.acked" "$BOOT_HARD_FAILURE_FILE" 2>/dev/null || true

    log_success "Boot default switched to @${sibling}"
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "  New default boot slot: @${sibling}"
    log "  @${booted} left untouched, now the fallback entry"
    log "  Please reboot — the system will boot into @${sibling}"
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

rollback_system() {
    log_section "System Rollback"
    # Disable the restore_candidate ERR trap while we're already doing a rollback.
    # Without this, any error inside rollback_system would re-trigger restore_candidate
    # causing infinite recursion.
    trap - ERR

    mkdir -p "$MOUNT_DIR"
    safe_mount "$ROOT_DEV" "$MOUNT_DIR" "subvolid=5"

    local booted
    booted=$(get_booted_subvol)
    [[ ! "$booted" =~ ^(blue|green)$ ]] && die "Cannot determine booted slot (got: '${booted}') — check /proc/cmdline and btrfs subvolume get-default /"

    # Read any recorded failure BEFORE assuming direction. Two real, distinct
    # cases (see switch_to_sibling_slot()'s comment above and AGENTS.md's
    # known-issues entry for the incident this branch fixes):
    #   1. No marker, or a marker naming the OTHER slot: a genuine confirmed
    #      fallback (or a manual invocation with no marker at all) — the
    #      "failed slot = opposite of booted" logic below is correct and
    #      unchanged for this case.
    #   2. A marker naming the SAME slot we're booted into: a same-slot
    #      timeout, no bootloader-level fallback occurred — handled
    #      entirely differently by switch_to_sibling_slot(), which does a
    #      boot-entry-only default switch with no subvolume repair.
    local recorded_fail=""
    if [[ -f /data/boot_failure ]]; then
        recorded_fail=$(cat /data/boot_failure 2>/dev/null | tr -d '[:space:]' || true)
    elif [[ -f /data/boot_failure.acked ]]; then
        recorded_fail=$(cat /data/boot_failure.acked 2>/dev/null | tr -d '[:space:]' || true)
    fi

    if [[ "$recorded_fail" =~ ^(blue|green)$ && "$recorded_fail" == "$booted" ]]; then
        switch_to_sibling_slot "$booted"
        return
    fi

    # The failed slot is otherwise the NON-booted slot
    # (the one that was supposed to be next but failed)
    local failed_slot
    if [[ "$booted" == "blue" ]]; then
        failed_slot="green"
    else
        failed_slot="blue"
    fi

    # If a recorded failure exists but disagrees with our derivation (which
    # should never happen in practice now that the same-slot case is
    # branched off above), warn but proceed with the derived value since
    # the user is running from the working slot.
    if [[ -n "$recorded_fail" && "$recorded_fail" =~ ^(blue|green)$ && "$recorded_fail" != "$failed_slot" ]]; then
        log_warn "boot_failure records @${recorded_fail} but booted slot @${booted} implies @${failed_slot} failed"
        log_warn "Using @${failed_slot} (derived from booted slot) — boot_failure may be stale"
    fi

    # Booted into the NEWER system with no recorded failure: the user updated
    # and wants the previous system back (what the docs, the fleet guide's
    # `ssh ... 'shani-deploy -r && reboot'` and shani-update mean by
    # rollback). The repair path below would instead overwrite that previous
    # system with a copy of the booted one - @${failed_slot} has no backup
    # (it was never a deploy candidate), so it gets snapshotted from
    # @${booted} and the old version is gone (found by shani-testbed's gate,
    # 2026-09-24). Switch the default back instead; nothing is deleted.
    local _bv _ov
    _bv=$(tr -cd '0-9' < "$MOUNT_DIR/@${booted}/etc/shani-version" 2>/dev/null || true)
    _ov=$(tr -cd '0-9' < "$MOUNT_DIR/@${failed_slot}/etc/shani-version" 2>/dev/null || true)
    if [[ -z "$recorded_fail" && "$_bv" =~ ^[0-9]+$ && "$_ov" =~ ^[0-9]+$ ]] && (( _bv > _ov )); then
        log "Booted @${booted} (v${_bv}) is newer than @${failed_slot} (v${_ov}) - rolling back to @${failed_slot}"
        switch_to_sibling_slot "$booted" go-back
        return
    fi
    # Same rule when the versions TIE, which they do whenever two images are
    # built on one day (the version is the build date) or a release is
    # redeployed: a deploy backs up the slot it writes into
    # (<slot>_backup_<ts>), so a sibling with NO backup was never deployed
    # onto - it is the intact previous system, not a failed candidate. With no
    # recorded boot failure there is no evidence it is broken, and the repair
    # path below would snapshot it from @${booted}: the previous system gone,
    # replaced by a copy of the one being rolled back from. Found by
    # shani-testbed's suite (rollback:restored) on 2026-10-01, where the
    # bootstrap and the update were the same release.
    if [[ -z "$recorded_fail" ]] && ! btrfs subvolume list "$MOUNT_DIR" 2>/dev/null \
            | awk -v s="${failed_slot}_backup_" '$NF ~ s {f=1} END {exit !f}'; then
        log "@${failed_slot} has no backup (no deploy wrote into it) and no boot failure is recorded - rolling back to it, not overwriting it"
        switch_to_sibling_slot "$booted" go-back
        return
    fi

    CURRENT_SLOT="$booted"
    CANDIDATE_SLOT="$failed_slot"

    log_warn "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log_warn "  ROLLBACK DIRECTION"
    log_warn "  You are currently booted into: @${booted}"
    log_warn "  @${booted} will remain the DEFAULT boot slot"
    log_warn "  @${failed_slot} will be restored from its backup"
    log_warn ""
    log_warn "  If this is NOT what you want, press Ctrl+C now"
    log_warn "  and reboot into @${failed_slot} before running rollback."
    log_warn "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    sleep 5

    log "Booted slot (keeping): @${booted} | Slot being restored: @${failed_slot}"

    BACKUP_NAME=$(btrfs subvolume list "$MOUNT_DIR" 2>/dev/null | \
        awk -v s="${failed_slot}_backup_" '$NF ~ s {print $NF}' | sort | tail -1)
    BACKUP_NAME="${BACKUP_NAME#@}"

    if [[ -z "$BACKUP_NAME" ]]; then
        log_warn "No backup snapshot found for @${failed_slot} — will create a fresh snapshot from @${booted} as fallback"

        if btrfs_subvol_exists "$MOUNT_DIR/@${failed_slot}"; then
            local _nb_pre_delete
            _nb_pre_delete=$(get_booted_subvol)
            if [[ "$failed_slot" == "$_nb_pre_delete" ]]; then
                safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
                die "SAFETY ABORT: @${failed_slot} is the currently booted slot — refusing to touch it"
            fi
            btrfs property set -f -ts "$MOUNT_DIR/@${failed_slot}" ro false 2>/dev/null
            btrfs_subvolume_delete_safe "$MOUNT_DIR/@${failed_slot}" || true
        fi

        run_cmd btrfs subvolume snapshot "$MOUNT_DIR/@${booted}" "$MOUNT_DIR/@${failed_slot}"
        run_cmd btrfs property set -f -ts "$MOUNT_DIR/@${failed_slot}" ro true

        echo "$booted"       > "$MOUNT_DIR/@data/current-slot"
        echo "$failed_slot"  > "$MOUNT_DIR/@data/previous-slot"

        btrfs_subvol_exists "$MOUNT_DIR/temp_update/shanios_base" && \
            btrfs_subvolume_delete_safe "$MOUNT_DIR/temp_update/shanios_base" || true
        btrfs_subvol_exists "$MOUNT_DIR/temp_update" && \
            btrfs_subvolume_delete_safe "$MOUNT_DIR/temp_update" || true
        btrfs_sync "$MOUNT_DIR"

        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true

        # Generate UKI from within failed_slot chroot (snapshot of booted, so kernel is identical)
        local _rb_efi_ok=0
        if generate_uki "$failed_slot"; then
            _rb_efi_ok=1
        else
            log_warn "UKI generation failed — attempting to copy @${booted} UKI as fallback"
            # Staged and renamed, not copied onto the live path. `cp` onto an
            # existing file truncates it before writing, so a power cut mid-copy
            # leaves a truncated UKI at a path the bootloader reads on the next
            # boot - and this is the ROLLBACK path, so the moment it matters most
            # is the moment the machine is already in trouble.
            if cp "$ESP/EFI/${OS_NAME}/${OS_NAME}-${booted}.efi" \
                  "$ESP/EFI/${OS_NAME}/.${OS_NAME}-${failed_slot}.efi.tmp" 2>/dev/null \
               && mv -f "$ESP/EFI/${OS_NAME}/.${OS_NAME}-${failed_slot}.efi.tmp" \
                         "$ESP/EFI/${OS_NAME}/${OS_NAME}-${failed_slot}.efi"; then
                log_warn "Fallback EFI copy succeeded — @${failed_slot} will boot with @${booted} kernel"
                _rb_efi_ok=1
            else
                log_error "EFI restore failed — @${failed_slot} subvolume is ready but its EFI is broken"
                log_error "DO NOT reboot into @${failed_slot} — run: shani-deploy --rollback again after reboot"
            fi
        fi
        if ! (( _rb_efi_ok )); then
            log_error "WARNING: rollback subvolume is ready but EFI could not be fixed"
            log_error "Boot entries will keep @${booted} as default — DO NOT select @${failed_slot} at boot"
        fi
        finalize_boot_entries "$booted" "$failed_slot" "no-tries"
        rm -f "$REBOOT_NEEDED_FILE" 2>/dev/null || true
        # Clear all boot failure markers so a direct --rollback invocation leaves
        # a fully clean state (shani-update does this in _handle_fallback_boot,
        # but --rollback can be called independently of shani-update).
        rm -f "$BOOT_FAILURE_FILE" "${BOOT_FAILURE_FILE}.acked" "$BOOT_HARD_FAILURE_FILE" 2>/dev/null || true
        log_success "Fallback slot ready"
        log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        log "  Default boot slot: @${booted}"
        log "  Restored slot:     @${failed_slot} (snapshot of @${booted})"
        log "  Please reboot — the system will boot into @${booted}"
        log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        return
    fi

    log "Restoring @${failed_slot} from @${BACKUP_NAME}"

    # SAFETY: re-read booted slot immediately before any destructive operation.
    # Must never touch the booted slot regardless of what variables say.
    local pre_delete_booted
    pre_delete_booted=$(get_booted_subvol)
    if [[ "$failed_slot" == "$pre_delete_booted" ]]; then
        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
        die "SAFETY ABORT: @${failed_slot} is the currently booted slot — refusing to touch it"
    fi

    if btrfs_subvol_exists "$MOUNT_DIR/@${failed_slot}"; then
        run_cmd btrfs property set -f -ts "$MOUNT_DIR/@${failed_slot}" ro false
        run_cmd btrfs_subvolume_delete_safe "$MOUNT_DIR/@${failed_slot}"
    else
        log_warn "@${failed_slot} does not exist — restoring directly from backup without delete"
    fi
    run_cmd btrfs subvolume snapshot "$MOUNT_DIR/@${BACKUP_NAME}" "$MOUNT_DIR/@${failed_slot}"
    run_cmd btrfs property set -f -ts "$MOUNT_DIR/@${failed_slot}" ro true
    log_success "Restored @${failed_slot} from @${BACKUP_NAME}"

    btrfs_subvol_exists "$MOUNT_DIR/temp_update/shanios_base" && \
        btrfs_subvolume_delete_safe "$MOUNT_DIR/temp_update/shanios_base" || true
    btrfs_subvol_exists "$MOUNT_DIR/temp_update" && \
        btrfs_subvolume_delete_safe "$MOUNT_DIR/temp_update" || true
    btrfs_sync "$MOUNT_DIR"

    # Write slot markers before unmount.
    echo "$booted"      > "$MOUNT_DIR/@data/current-slot"
    echo "$failed_slot" > "$MOUNT_DIR/@data/previous-slot"

    safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || umount -R -l "$MOUNT_DIR" 2>/dev/null || die "Cannot unmount before UKI generation"

    # Generate UKI for restored slot — booted slot UKI is already valid.
    local _rb_efi_ok=0
    if generate_uki "$failed_slot"; then
        _rb_efi_ok=1
    else
        # generate_uki writes to a .tmp file and only mv into place on success.
        # A failure here means the existing EFI on ESP was NOT modified — it
        # still matches the restored subvolume (the pre-deploy state).
        log_warn "UKI regeneration failed — existing EFI on ESP was not modified and still matches @${failed_slot}"
        _rb_efi_ok=1
    fi
    if ! (( _rb_efi_ok )); then
        log_error "WARNING: rollback subvolume is ready but EFI could not be fixed"
        log_error "Boot entries will keep @${booted} as default — DO NOT select @${failed_slot} at boot"
    fi
    finalize_boot_entries "$booted" "$failed_slot" "no-tries"
    rm -f "$REBOOT_NEEDED_FILE" 2>/dev/null || true
    # Clear all boot failure markers so a direct --rollback invocation leaves
    # a fully clean state (shani-update does this in _handle_fallback_boot,
    # but --rollback can be called independently of shani-update).
    rm -f "$BOOT_FAILURE_FILE" "${BOOT_FAILURE_FILE}.acked" "$BOOT_HARD_FAILURE_FILE" 2>/dev/null || true

    log_success "Rollback complete"
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "  Default boot slot: @${booted}"
    log "  Restored slot:     @${failed_slot} (ready for next deploy)"
    log "  Please reboot — the system will boot into @${booted}"
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

#####################################
### Verify Existing Deployment    ###
#####################################

# Status-prefixed row: _row KEY "OK|!!|!|--  message" — a minimal,
# self-contained copy of shani-health.sh's row convention, scoped to
# verify_existing_deployment() below (no JSON/Nagios output here, unlike
# shani-health.sh, so the full _record_check machinery isn't needed).
_row() {
    local key="$1" val="$2"
    local prefix="${val%%  *}"
    local rest="${val#*  }"
    local color=""
    case "$prefix" in
        OK) color='\033[0;32m' ;;
        !!) color='\033[0;31m' ;;
        !)  color='\033[0;33m' ;;
    esac
    echo -e "  $(printf '%-16s' "$key") ${color}${rest}\033[0m" >&2
}

# Recommendation line, printed immediately under the row it follows.
_rec() {
    echo -e "    \033[0;33m-> $*\033[0m" >&2
}

verify_existing_deployment() {
    log_section "Verify Existing Deployment"
    check_root

    local booted current_slot candidate_slot version profile channel
    booted=$(get_booted_subvol)
    current_slot=$(cat /data/current-slot 2>/dev/null | tr -d '[:space:]' || echo "unknown")
    candidate_slot=$(cat /data/previous-slot 2>/dev/null | tr -d '[:space:]' || echo "unknown")
    version=$(cat /etc/shani-version 2>/dev/null || echo "unknown")
    profile=$(cat /etc/shani-profile 2>/dev/null || echo "unknown")
    channel=$(cat "$CHANNEL_FILE" 2>/dev/null | tr -d '[:space:]' || echo "unknown")

    _row "Booted Slot"   "--  @${booted}"
    _row "Current Slot"  "--  @${current_slot}"
    _row "Candidate Slot" "--  @${candidate_slot}"
    _row "Version"       "--  v${version}"
    _row "Profile"       "--  ${profile}"
    _row "Channel"       "--  ${channel}"

    local issues=0

    # Check slot consistency
    if [[ "$booted" != "$current_slot" ]]; then
        _row "Slot Check"    "!!  booted (@${booted}) != current-slot (@${current_slot})"
        _rec "Slot mismatch detected — run: shani-deploy --rollback"
        issues=$(( issues + 1 ))
    else
        _row "Slot Check"    "OK  booted slot matches current-slot"
    fi

    # Check UKI signatures
    local esp_mounted=0
    if ! mountpoint -q "$ESP" 2>/dev/null; then
        if mount LABEL=shani_boot "$ESP" 2>/dev/null; then
            esp_mounted=1
        fi
    fi

    local uki_booted="$ESP/EFI/${OS_NAME}/${OS_NAME}-${booted}.efi"
    local uki_candidate="$ESP/EFI/${OS_NAME}/${OS_NAME}-${candidate_slot}.efi"

    if [[ -f "$uki_booted" ]] && sbverify --cert /etc/secureboot/keys/MOK.crt "$uki_booted" &>/dev/null; then
        _row "UKI Booted"    "OK  signature valid"
    else
        _row "UKI Booted"    "!!  missing or invalid signature"
        issues=$(( issues + 1 ))
    fi

    if [[ -f "$uki_candidate" ]] && sbverify --cert /etc/secureboot/keys/MOK.crt "$uki_candidate" &>/dev/null; then
        _row "UKI Candidate" "OK  signature valid"
    else
        _row "UKI Candidate" "!!  missing or invalid signature"
        issues=$(( issues + 1 ))
    fi

    # Check boot entries
    if mountpoint -q "$ESP" 2>/dev/null; then
        local loader_conf="$ESP/loader/loader.conf"
        if [[ -f "$loader_conf" ]]; then
            local default_entry=$(grep '^default ' "$loader_conf" 2>/dev/null | awk '{print $2}' || echo "")
            if [[ -n "$default_entry" ]] && echo "$default_entry" | grep -qiE "(^|[-_])${current_slot}([-_+.]|$)"; then
                _row "Boot Default"  "OK  points to @${current_slot}"
            else
                _row "Boot Default"  "!!  default entry mismatch"
                issues=$(( issues + 1 ))
            fi
        fi
    fi

    if [[ $esp_mounted -eq 1 ]]; then
        umount "$ESP" 2>/dev/null || true
    fi

    # Check for pending deployment
    if [[ -f "$DEPLOY_PENDING" ]]; then
        _row "Deploy State"  "!   deployment_pending flag exists"
        issues=$(( issues + 1 ))
    else
        _row "Deploy State"  "OK  no pending deployment"
    fi

    # Check reboot needed
    if [[ -f "$REBOOT_NEEDED_FILE" ]]; then
        local ver
        ver=$(cat "$REBOOT_NEEDED_FILE" 2>/dev/null | tr -cd '0-9A-Za-z.-' | head -c 32)
        _row "Reboot Status" "!   reboot needed for v${ver}"
    else
        _row "Reboot Status" "OK  no pending reboot"
    fi

    # Check backup availability
    mkdir -p "$MOUNT_DIR"
    if mount -o subvolid=5 "$ROOT_DEV" "$MOUNT_DIR" 2>/dev/null; then
        local _svol_list
        _svol_list=$(btrfs subvolume list "$MOUNT_DIR" 2>/dev/null || echo "")
        for slot in blue green; do
            local has_backup
            has_backup=$(echo "$_svol_list" | awk -v s="${slot}_backup_" '$NF ~ s {print $NF; exit}' || echo "")
            if [[ -n "$has_backup" ]]; then
                local bk_created
                bk_created=$(btrfs subvolume show "$MOUNT_DIR/${has_backup}" 2>/dev/null | awk '/Creation time:/{sub(/^.*Creation time:[[:space:]]*/, ""); print; exit}' || true)
                _row "Backup @${slot}" "OK  ${has_backup} (created: ${bk_created:-unknown})"
            elif [[ "$slot" == "$booted" ]]; then
                # A backup is taken of the slot an update overwrites, never
                # of the running one - its absence is the normal state
                _row "Backup @${slot}" "--  none (the running slot needs none)"
            else
                # Only an overwritten slot has one: none yet on a fresh
                # install, and rollback by boot-default switch still works
                _row "Backup @${slot}" "!   none yet (taken when the next update overwrites it)"
            fi
        done
        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
    else
        _row "Backups"       "!   could not mount root filesystem to check"
    fi

    echo ""
    if [[ $issues -eq 0 ]]; then
        log_success "All verification checks passed"
        return 0
    else
        log_error "Verification found $issues issue(s)"
        return 1
    fi
}

#####################################
### List Backups                  ###
#####################################

list_backups() {
    log_section "Available Rollback Backups"
    check_root

    mkdir -p "$MOUNT_DIR"
    if ! mount -o subvolid=5 "$ROOT_DEV" "$MOUNT_DIR" 2>/dev/null; then
        die "Could not mount root filesystem"
    fi

    local _svol_list
    _svol_list=$(btrfs subvolume list "$MOUNT_DIR" 2>/dev/null || echo "")

    for slot in blue green; do
        log "Slot: @${slot}"
        local found=0
        while IFS= read -r backup; do
            [[ -z "$backup" ]] && continue
            [[ "$backup" =~ ^@${slot}_backup_[0-9]{10,14}$ ]] || continue
            found=1
            local bk_path="$MOUNT_DIR/${backup}"
            local bk_created bk_size
            bk_created=$(btrfs subvolume show "$MOUNT_DIR/${backup}" 2>/dev/null | awk '/Creation time:/{sub(/^.*Creation time:[[:space:]]*/, ""); print; exit}' || true)
            if [[ -d "$bk_path" ]]; then
                bk_size=$(du -sh "$bk_path" 2>/dev/null | awk '{print $1}' || echo "?")
            else
                bk_size="?"
            fi
            printf "  └─ %s  (created: %s, size: %s)\n" "${backup#@}" "${bk_created:-unknown}" "$bk_size"
        done < <(echo "$_svol_list" | awk -v s="${slot}_backup_" '$NF ~ s {print $NF}' | sort)

        if [[ $found -eq 0 ]]; then
            log "  (no backups found)"
        fi
    done

    safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
    return 0
}

# --list-backups --json: machine-readable backup listing for Shani Cassini's
# Updates & Rollback page. One entry per slot, each carrying the slot's own
# OS version so the UI can answer "what can I roll back to, and what is each
# slot running" without a second privileged call.
#
# The version comes from the slot's /etc/shani-version — the same file
# rollback_system() reads, the same `tr -cd '0-9'` parse — so the listing and
# the rollback logic can never disagree about a slot's version. It is
# deliberately NOT folded into --status --json: that one is dispatched before
# check_root and the deploy lock (a read-only, unprivileged contract that
# tests/test-status-json.sh pins), and a slot's version is only reachable
# through the subvolid=5 mount this function takes.
#
# The document is assembled with `jq -nc --arg`, never by printf
# concatenation: `btrfs subvolume show`'s "Creation time:" value is free-form
# and routinely contains spaces, colons, quotes and backslashes, any of which
# would produce an unparseable document if interpolated into a printf template.
#
# The mount is exception-safe. The RETURN trap covers the normal return, and
# every failure path unmounts explicitly before dying — because bash does NOT
# run a RETURN trap on `exit` (verified: f(){ trap 'echo T' RETURN; exit 1; }
# prints nothing), so the trap alone would leak the subvolid=5 mount. That is
# exactly what list_backups() does today: it has no trap at all.
list_backups_json() {
    check_root
    if ! command -v jq >/dev/null 2>&1; then
        die "jq is required for --list-backups --json"
    fi

    mkdir -p "$MOUNT_DIR"
    if ! mount -o subvolid=5 "$ROOT_DEV" "$MOUNT_DIR" 2>/dev/null; then
        die "Could not mount root filesystem"
    fi
    # Self-clear: a RETURN trap re-fires on every ANCESTOR function's return
    # too, not just this one's (see AGENTS.md), and $MOUNT_DIR is global here.
    trap 'safe_umount "$MOUNT_DIR" 2>/dev/null || force_umount_all "$MOUNT_DIR" || true; trap - RETURN' RETURN

    local _json
    if ! _json=$(_list_backups_json_collect); then
        safe_umount "$MOUNT_DIR" 2>/dev/null || force_umount_all "$MOUNT_DIR" || true
        trap - RETURN
        die "Could not build the --list-backups --json document"
    fi
    printf '%s\n' "$_json"
    return 0
}

# Body of list_backups_json(), run in a command substitution so a failure
# kills only this subshell while the caller still owns (and releases) the
# mount. Writes the finished document to stdout and nothing else.
#
# Failures are returned explicitly rather than left to `set -e`: a command
# substitution on the right of `if !` inherits the *suppressed* errexit, so a
# `set -e`-only guard here would silently produce a truncated document.
_list_backups_json_collect() {
    local _svol_list _slots="" _slot _ver _bk _created _size
    local _bk_objs _slot_json _obj _out

    _svol_list=$(btrfs subvolume list "$MOUNT_DIR" 2>/dev/null || echo "")

    for _slot in blue green; do
        _ver=$(tr -cd '0-9' 2>/dev/null < "$MOUNT_DIR/@${_slot}/etc/shani-version" || true)
        _bk_objs=""
        while IFS= read -r _bk; do
            if [[ -z "$_bk" ]]; then continue; fi
            if [[ ! "$_bk" =~ ^@${_slot}_backup_[0-9]{10,14}$ ]]; then continue; fi
            # Strip everything up to and including the label's trailing
            # whitespace rather than picking a fixed field: btrfs pads this
            # line with a variable number of tabs, so `-F'\t' ... $2` — the
            # idiom the human listings use — silently yields "" for some of
            # them. Free-form value after the label is passed to jq --arg
            # untouched, quotes and backslashes included.
            _created=$(btrfs subvolume show "$MOUNT_DIR/${_bk}" 2>/dev/null \
                | awk '/Creation time:/{sub(/^.*Creation time:[[:space:]]*/, ""); print; exit}' \
                || echo "unknown")
            if [[ -z "$_created" ]]; then _created="unknown"; fi
            if [[ -d "$MOUNT_DIR/${_bk}" ]]; then
                _size=$(du -sh "$MOUNT_DIR/${_bk}" 2>/dev/null | awk '{print $1}' || echo "?")
            else
                _size="?"
            fi
            if ! _obj=$(jq -nc --arg name "$_bk" --arg created "$_created" --arg size "$_size" \
                '{name:$name, created:$created, size:$size}'); then
                return 1
            fi
            _bk_objs+="$_obj"$'\n'
        done < <(printf '%s\n' "$_svol_list" | awk -v s="${_slot}_backup_" '$NF ~ s {print $NF}' | sort)

        if ! _slot_json=$(printf '%s' "$_bk_objs" | jq -s -c --arg slot "$_slot" --arg version "$_ver" \
            '{slot:$slot, version:$version, backups:.}'); then
            return 1
        fi
        _slots+="$_slot_json"$'\n'
    done

    if ! _out=$(printf '%s' "$_slots" | jq -s -c '{slots:.}'); then
        return 1
    fi
    printf '%s\n' "$_out"
}

#####################################
### Channel Status                ###
#####################################

# --status [--check] --json: read-only state for GUIs (Shani Cassini) and
# scripts. Needs no root and takes no deploy lock (handled before both in
# main): only world-readable files, plus with --check the channel pointers
# over HTTPS. Values are sanitized to [0-9A-Za-z._-], so plain printf JSON.
#
# Every recovery field below is read from a marker some other part of this
# repo really writes, and unreadable/absent state is reported empty or false,
# never guessed. The system recovers on its own (shani-auto-rollback.timer);
# this only tells the user what the markers actually say.
#   boot_failure        slot from $BOOT_FAILURE_FILE, else from the
#                       $BOOT_FAILURE_FILE.acked copy left behind once the
#                       marker was acknowledged — the same precedence
#                       rollback_system() uses, so --status can never
#                       disagree with what --rollback would act on.
#                       "" = no failure recorded.
#   boot_hard_failure   slot from $BOOT_HARD_FAILURE_FILE, written by the
#                       dracut initramfs hook before the root mount is even
#                       attempted; takes priority over the soft marker.
#                       "" = none recorded.
#   auto_rollback_done  true once unattended shani-auto-rollback has run THIS
#                       boot. Written on success AND on failure (it is the
#                       "do not retry this boot" flag) and cleared at the
#                       start of every boot by mark-boot-in-progress.service,
#                       so true means "already attempted this boot", NOT
#                       "recovered" — the outcome is in the journal.
#   reboot_needed       version from $REBOOT_NEEDED_FILE, written by
#                       finalize_update() and removed by every rollback path;
#                       /run is tmpfs so it also vanishes on the next reboot.
#                       "" = no finished deploy awaiting a reboot.
#   candidate_boot      true only while such a finished deploy is still
#                       pending in this session: the reboot marker exists AND
#                       the slot markers show the default really moved to the
#                       other slot while we keep running the old one. It must
#                       NOT be derived from `booted != current` alone — that
#                       is equally true after a bootloader fallback (a
#                       failure, see boot_failure) and after a rollback has
#                       already switched the default, where nothing is pending
#                       at all. Fails closed to false when either input is
#                       missing or not a real slot name.
# `booted_slot` is "" when the running subvolume cannot be determined at all
# (no subvol= on /proc/cmdline and no btrfs default) — reported, not fatal.
status_json() {
    local check="$1" booted cur prev ver prof chan fail
    # `|| booted=""` must sit OUTSIDE the substitution: get_booted_subvol
    # ends in die(), and an `exit` inside $(...) terminates the subshell
    # before an inner `|| true` can run, so the assignment itself returns
    # non-zero and aborts the whole script under `set -e` — no JSON at all.
    booted=$(get_booted_subvol 2>/dev/null) || booted=""
    cur=$(tr -cd 'a-z' 2>/dev/null < "$CURRENT_SLOT_FILE" || true)
    prev=$(tr -cd 'a-z' 2>/dev/null < "$PREV_SLOT_FILE" || true)
    ver=$(tr -cd '0-9' 2>/dev/null < /etc/shani-version || true)
    prof=$(tr -cd 'a-z0-9_-' 2>/dev/null < /etc/shani-profile || true)
    chan=$(read_channel_from_file 2>/dev/null || true); chan=${chan:-stable}
    if [[ -f "$BOOT_FAILURE_FILE" ]]; then
        fail=$(tr -cd 'a-z' 2>/dev/null < "$BOOT_FAILURE_FILE" || true)
    elif [[ -f "${BOOT_FAILURE_FILE}.acked" ]]; then
        fail=$(tr -cd 'a-z' 2>/dev/null < "${BOOT_FAILURE_FILE}.acked" || true)
    else
        fail=""
    fi
    local hard auto=false reboot candidate=false
    hard=$(tr -cd 'a-z' 2>/dev/null < "$BOOT_HARD_FAILURE_FILE" || true)
    if [[ -f "$AUTO_ROLLBACK_DONE_FILE" ]]; then
        auto=true
    fi
    if [[ -f "$REBOOT_NEEDED_FILE" ]]; then
        reboot=$(tr -cd '0-9A-Za-z.-' 2>/dev/null < "$REBOOT_NEEDED_FILE" | head -c 32 || true)
    else
        reboot=""
    fi
    if [[ -n "$reboot" && "$cur" =~ ^(blue|green)$ && "$booted" =~ ^(blue|green)$ && "$booted" != "$cur" ]]; then
        candidate=true
    fi
    local remote_stable="" remote_latest="" update="null" f
    if [[ "$check" == yes && -n "$prof" ]]; then
        for f in stable latest; do
            local v
            v=$(curl -fsSL --connect-timeout 5 --max-time 10 "${R2_BASE_URL}/${prof}/${f}.txt" 2>/dev/null \
                | grep -oE '[0-9]{8}' | head -1 || true)
            [[ $f == stable ]] && remote_stable=$v || remote_latest=$v
        done
        local want; [[ $chan == latest ]] && want=$remote_latest || want=$remote_stable
        if [[ -n "$want" && -n "$ver" ]]; then
            (( want > ver )) && update=true || update=false
        fi
    fi
    printf '{"version":"%s","profile":"%s","channel":"%s","booted_slot":"%s","current_slot":"%s","previous_slot":"%s","boot_failure":"%s","boot_hard_failure":"%s","auto_rollback_done":%s,"candidate_boot":%s,"reboot_needed":"%s","remote":{"stable":"%s","latest":"%s"},"update_available":%s}\n' \
        "$ver" "$prof" "$chan" "$booted" "$cur" "$prev" "$fail" "$hard" "$auto" "$candidate" "$reboot" "$remote_stable" "$remote_latest" "$update"
}

channel_status() {
    log_section "Channel Status"
    check_tools
    check_internet

    local channel="${UPDATE_CHANNEL:-stable}"
    local profile
    profile=$(cat /etc/shani-profile 2>/dev/null | tr -d '[:space:]' || echo "unknown")
    local current_version
    current_version=$(cat /etc/shani-version 2>/dev/null | tr -cd '0-9' || echo "unknown")

    _row "Current Channel" "--  ${channel}"
    _row "Current Version" "--  v${current_version}"
    _row "Profile"         "--  ${profile}"

    local mirror_base
    mirror_base=$(get_mirror_url "shanios" "${profile}" "latest.txt")
    if [[ -z "$mirror_base" ]]; then
        log_warn "Could not discover mirror"
        return 1
    fi

    local latest_url="${mirror_base}/latest.txt"
    local stable_url="${mirror_base}/stable.txt"
    local latest_version="" stable_version=""

    # Use a temporary file to avoid command substitution issues
    local tmp_latest tmp_stable
    tmp_latest=$(mktemp /run/shanios-latest.XXXXXX)
    tmp_stable=$(mktemp /run/shanios-stable.XXXXXX)

    if (( HAS_CURL )); then
        timeout 15 curl -fsSL --connect-timeout 5 --max-time 10 "$latest_url" > "$tmp_latest" 2>/dev/null || true
        timeout 15 curl -fsSL --connect-timeout 5 --max-time 10 "$stable_url" > "$tmp_stable" 2>/dev/null || true
    elif (( HAS_WGET )); then
        timeout 15 wget -q --timeout=10 --tries=1 -O "$tmp_latest" "$latest_url" 2>/dev/null || true
        timeout 15 wget -q --timeout=10 --tries=1 -O "$tmp_stable" "$stable_url" 2>/dev/null || true
    fi

    if [[ -s "$tmp_latest" ]]; then
        latest_version=$(cat "$tmp_latest" | tr -cd '0-9A-Za-z.-' | head -c 32)
        _row "Latest Channel"  "--  v${latest_version}"
        if [[ "$latest_version" != "$current_version" && "$channel" == "latest" ]]; then
            _row "Update Available" "!!  v${current_version} → v${latest_version}"
        fi
    else
        _row "Latest Channel"  "!   unavailable"
    fi

    if [[ -s "$tmp_stable" ]]; then
        stable_version=$(cat "$tmp_stable" | tr -cd '0-9A-Za-z.-' | head -c 32)
        _row "Stable Channel"  "--  v${stable_version}"
        if [[ "$stable_version" != "$current_version" && "$channel" == "stable" ]]; then
            _row "Update Available" "!!  v${current_version} → v${stable_version}"
        fi
    else
        _row "Stable Channel"  "!   unavailable"
    fi

    rm -f "$tmp_latest" "$tmp_stable"

    # Also check local download cache
    if [[ -d "$DOWNLOAD_DIR" ]]; then
        local cached
        cached=$(find "$DOWNLOAD_DIR" -maxdepth 1 -type f -name "shanios-*.zst" -printf "%T@ %p\n" 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2- || echo "")
        if [[ -n "$cached" ]]; then
            local cached_name cached_date
            cached_name=$(basename "$cached")
            cached_date=$(stat -c '%y' "$cached" 2>/dev/null | cut -d. -f1 || echo "unknown")
            _row "Cached Image"    "--  ${cached_name} (downloaded: ${cached_date})"
        fi
    fi

    return 0
}

#####################################
### Subvolume Management          ###
#####################################

parse_fstab_subvolumes() {
    [[ -f "$1" ]] || return 1
    # [-] in the class: @shani-chronoa parsed as "shani" before 2026-11-19, so a
    # deploy never created @shani-chronoa on an older install (its models then
    # lived on the /var tmpfs) and created a stray, empty @shani instead.
    awk '/LABEL=shani_root.*subvol=@/ && !/^[[:space:]]*#/ {
        match($0, /subvol=@([a-zA-Z0-9_-]+)/, a);
        if (a[1] != "blue" && a[1] != "green") print a[1]
    }' "$1" | sort -u
}

create_swapfile() {
    local file="$1" size_mb="$2" avail_mb="$3"
    (( avail_mb < size_mb )) && { log_warn "Insufficient space for swapfile: need ${size_mb}MB, have ${avail_mb}MB"; return 1; }

    log "Creating ${size_mb}MB swapfile"

    if btrfs filesystem mkswapfile --size "${size_mb}M" "$file" 2>/dev/null; then
        chmod 600 "$file"
        log_success "Swapfile created (btrfs)"
        return 0
    fi

    if truncate -s "${size_mb}M" "$file" 2>/dev/null && chmod 600 "$file" && \
       chattr +C "$file" 2>/dev/null && mkswap "$file" &>/dev/null; then
        log_success "Swapfile created (truncate)"
        return 0
    fi

    if dd if=/dev/zero of="$file" bs=1M count="$size_mb" status=none 2>/dev/null && \
       chmod 600 "$file" && mkswap "$file" &>/dev/null; then
        log_success "Swapfile created (dd)"
        return 0
    fi

    log_error "All swapfile creation methods failed for: $file"
    rm -f "$file"
    return 1
}

parse_fstab_bind_dirs() {
    [[ -f "$1" ]] || return 1
    awk '/[[:space:]]bind[,[:space:]]/ && !/^[[:space:]]*#/ {
        if ($4 ~ /bind/ && $1 ~ /^\/data\//) print $1
    }' "$1" | sort -u
}

run_migrations() {
    log_section "Migration Hooks"

    # One-time, per-name post-receive migrations, modelled on ChimeraOS's
    # /usr/lib/frzr.d/*.migration: each script defines post_install(mount_path)
    # and is run exactly once against the freshly-received slot, with its
    # completion recorded so a rollback to the previous slot never re-runs it.
    #
    # Why this exists: shani-deploy's deploy_update() does btrfs receive into
    # temp_update then snapshots it onto @CANDIDATE_SLOT. Everything in the new
    # slot is byte-for-byte what the builder shipped — there is no install-time
    # hook that runs on the receiving machine. A config file that needs to move
    # or a service that needs enabling after a slot switch therefore has no
    # home: it either had to be baked into the image (wrong for machine-local
    # state) or done by hand. This gives post-receive a place to land.
    #
    # Scripts are discovered by prefix in /usr/local/bin (shani-migrate-*.sh),
    # which the shani-deploy PKGBUILD's scripts/* glob already installs. Each
    # must define post_install(); a script without one is skipped with a warn,
    # never a fatal error — a broken migration must not block deployment.
    #
    # Completion is tracked by a marker under /data/shani/migrations-done/
    # (persists across slot switches, so a rollback does not re-run). /data is
    # the overlay-backed persistent store, so the marker survives reboot.
    [[ "${DRY_RUN}" == "yes" ]] && { log "[DRY-RUN] Would run migrations"; return 0; }

    # Overridable for testing (defaults to where the PKGBUILD installs them).
    local migrate_dir="${SHANIOS_MIGRATION_DIR:-/usr/local/bin}"
    local -a scripts=()
    local f
    for f in "${migrate_dir}"/shani-migrate-*.sh; do
        [[ -e "$f" ]] && scripts+=("$f")
    done
    if [[ ${#scripts[@]} -eq 0 ]]; then
        log "No migration scripts found — nothing to do"
        return 0
    fi

    mkdir -p "$MOUNT_DIR"
    safe_mount "$ROOT_DEV" "$MOUNT_DIR" "subvolid=5" \
        || { log_error "Could not mount root for migrations"; return 1; }
    # Self-clear: a RETURN trap re-fires on every ANCESTOR function's return
    # too, not just this one's, until cleared.
    trap 'safe_umount "$MOUNT_DIR" 2>/dev/null || force_umount_all "$MOUNT_DIR" || true; trap - RETURN' RETURN

    # Overridable for testing (defaults to the real persistent store).
    local data_dir="${SHANIOS_DATA_DIR:-/data}"
    local marker_dir="${data_dir}/shani/migrations-done"
    mkdir -p "$marker_dir"

    local script name marker
    for script in "${scripts[@]}"; do
        name="$(basename "$script" .sh)"
        marker="${marker_dir}/${name}.done"

        if [[ -f "$marker" ]]; then
            log_verbose "Migration ${name}: already applied (marker present), skipping"
            continue
        fi

        log "Running migration: ${name}"
        # Source in a subshell so a migration's locals/helpers cannot leak
        # into this function's namespace or clobber its variables.
        # || rc=$? is required: under set -e a bare failing subshell would
        # abort run_migrations here, before the failure is even logged.
        local rc=0
        (
            set +e
            source "$script"
            if [[ "$(type -t post_install)" != "function" ]]; then
                echo "  ERROR: ${script} defines no post_install() — skipping" >&2
                exit 1
            fi
            post_install "$MOUNT_DIR"
        ) || rc=$?

        if [[ $rc -ne 0 ]]; then
            log_warn "Migration ${name} failed (exit ${rc}) — continuing; it will retry on the next deploy"
            continue
        fi

        touch "$marker"
        log_success "Migration ${name} applied"
    done

    btrfs_sync "$MOUNT_DIR"
    log "Migrations complete"
}

verify_and_create_subvolumes() {
    log_section "Filesystem Structure Verification"

    mkdir -p "$MOUNT_DIR"
    safe_mount "$ROOT_DEV" "$MOUNT_DIR" "subvolid=5"
    # Self-clear: a RETURN trap re-fires on every ANCESTOR function's return
    # too, not just this one's, until cleared (live-confirmed elsewhere in
    # this codebase — MOUNT_DIR being global here means this wasn't crashing,
    # but a stale trap firing mid-flow could still unmount it while a later
    # phase is actively using it).
    trap 'safe_umount "$MOUNT_DIR" 2>/dev/null || force_umount_all "$MOUNT_DIR" || true; trap - RETURN' RETURN

    local fstab="$MOUNT_DIR/@${CANDIDATE_SLOT}/etc/fstab"
    if [[ ! -f "$fstab" ]]; then
        log_verbose "No fstab found at ${fstab} — skipping subvolume and bind-dir verification"
        return 0
    fi

    # Check subvolumes from fstab
    mapfile -t required < <(parse_fstab_subvolumes "$fstab")

    if [[ ${#required[@]} -eq 0 ]]; then
        log_verbose "No additional subvolumes required"
    else
        log "Required subvolumes: ${required[*]}"

        local -a missing=()
        for sub in "${required[@]}"; do
            btrfs_subvol_exists "$MOUNT_DIR/@${sub}" || missing+=("$sub")
        done

        if [[ ${#missing[@]} -eq 0 ]]; then
            log_success "All subvolumes exist"
        else
            log "Creating ${#missing[@]} missing subvolume(s)"

            for sub in "${missing[@]}"; do
                run_cmd btrfs subvolume create "$MOUNT_DIR/@${sub}"

                case "$sub" in
                    swap)
                        [[ "${DRY_RUN}" == "yes" ]] && continue
                        chattr +C "$MOUNT_DIR/@${sub}" 2>/dev/null || \
                            log_warn "Could not set no-COW on @${sub}"

                        local swapfile="$MOUNT_DIR/@${sub}/swapfile"
                        if [[ ! -f "$swapfile" ]]; then
                            local mem
                            mem=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}' || echo "2048")
                            local avail
                            avail=$(get_btrfs_available_mb "$MOUNT_DIR")
                            # never into the space this deploy (and the next)
                            # needs - same rule as the installer's swapfile
                            local swap_mb=$(( avail - MIN_FREE_SPACE_MB - 2048 ))
                            (( swap_mb > mem )) && swap_mb=$mem
                            if (( swap_mb >= 1024 )); then
                                create_swapfile "$swapfile" "$swap_mb" "$avail" || \
                                    log_warn "Swapfile creation failed"
                            else
                                log_warn "No room for a swapfile after keeping space for updates - zram covers swap"
                            fi
                        fi
                        ;;

                    data)
                        [[ "${DRY_RUN}" == "yes" ]] && continue
                        mkdir -p "$MOUNT_DIR/@data/overlay/"{etc,var}/{upper,work} 2>/dev/null || \
                            log_warn "Could not create overlay directories"
                        mkdir -p "$MOUNT_DIR/@data/downloads" 2>/dev/null || \
                            log_warn "Could not create downloads directory"

                        if [[ ! -f "$MOUNT_DIR/@data/current-slot" ]]; then
                            echo "${CURRENT_SLOT:-blue}" > "$MOUNT_DIR/@data/current-slot" 2>/dev/null || \
                                log_warn "Could not create current-slot marker"
                        fi
                        if [[ ! -f "$MOUNT_DIR/@data/previous-slot" ]]; then
                            echo "${CANDIDATE_SLOT:-green}" > "$MOUNT_DIR/@data/previous-slot" 2>/dev/null || \
                                log_warn "Could not create previous-slot marker"
                        fi
                        ;;
                esac

                log_success "Created: @${sub}"
            done
        fi
    fi

    # Check bind mount directories from fstab
    mapfile -t bind_dirs < <(parse_fstab_bind_dirs "$fstab")

    if [[ ${#bind_dirs[@]} -gt 0 ]] && ! btrfs_subvol_exists "$MOUNT_DIR/@data"; then
        log_warn "@data missing - bind mount sources not checked"
    elif [[ ${#bind_dirs[@]} -gt 0 ]]; then
        log "Checking ${#bind_dirs[@]} bind mount director(ies)"

        local created=0
        for dir in "${bind_dirs[@]}"; do
            # $MOUNT_DIR is the Btrfs top level, where /data is the @data
            # subvolume (parse_fstab_bind_dirs only returns /data/... sources).
            # "$MOUNT_DIR/${dir#/}" created a stray top-level data/varlib/*
            # tree on every deploy and never the real source, so a bind a new
            # image added to fstab had no source at boot (found by
            # shani-testbed, 2026-09-24).
            local full_path="$MOUNT_DIR/@data/${dir#/data/}"

            if [[ -d "$full_path" ]]; then
                log_verbose "Exists: $dir"
                continue
            fi

            if [[ "${DRY_RUN}" == "yes" ]]; then
                log "[DRY-RUN] Would create: $dir"
                created=$((created + 1))
            else
                if mkdir -p "$full_path" 2>/dev/null; then
                    log_verbose "Created: $dir"
                    created=$((created + 1))
                else
                    log_warn "Failed to create: $dir (non-critical)"
                fi
            fi
        done

        if (( created > 0 )); then
            log_success "Created ${created} bind director(ies)"
        fi
    fi

    log_success "Filesystem structure verified"
}
#####################################
### Deployment Logic              ###
#####################################
validate_boot() {
    log_section "Boot Validation"

    local booted
    booted=$(get_booted_subvol)

    CURRENT_SLOT=$(cat /data/current-slot 2>/dev/null | tr -d '[:space:]') || true

    if [[ ! "$CURRENT_SLOT" =~ ^(blue|green)$ ]]; then
        log_warn "Slot marker is invalid or missing — using live boot slot @${booted}"
        CURRENT_SLOT="$booted"
        mkdir -p /data
        echo "$CURRENT_SLOT" > /data/current-slot
        log "Slot marker corrected to: @${CURRENT_SLOT}"
    fi

    log "Slot marker says: @${CURRENT_SLOT}"
    log "Actually booted:  @${booted}"

    if [[ "$booted" != "$CURRENT_SLOT" ]]; then
        if [[ "${FORCE_UPDATE:-no}" == "yes" ]]; then
            # If a reboot-needed marker exists the user deployed successfully and
            # just hasn't rebooted yet. Warn clearly before overwriting that slot.
            if [[ -f "$REBOOT_NEEDED_FILE" ]]; then
                local pending_ver
                pending_ver=$(cat "$REBOOT_NEEDED_FILE" 2>/dev/null | tr -cd '0-9A-Za-z.-' | head -c 32)
                log_warn "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                log_warn "  WARNING: A deployment to v${pending_ver} is pending reboot"
                log_warn "  --force will OVERWRITE @${CURRENT_SLOT} and discard that deployment"
                log_warn "  To keep it: reboot first, then run shani-deploy again"
                log_warn "  Continuing in 10 seconds — press Ctrl+C to abort"
                log_warn "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                sleep 10
            fi
            log_warn "Slot mismatch detected (marker=@${CURRENT_SLOT}, booted=@${booted}) — correcting marker due to --force"
            CURRENT_SLOT="$booted"
            mkdir -p /data
            echo "$CURRENT_SLOT" > /data/current-slot
        else
            if [[ ! -f "$DEPLOY_PENDING" ]]; then
                log_warn "SLOT MISMATCH: marker says @${CURRENT_SLOT} but you are running @${booted}"
                log_warn "Possible causes:"
                log_warn "  1. Update was deployed but system not yet rebooted — please reboot to apply"
                log_warn "  2. Last update failed to boot and bootloader fell back — run --rollback to fix"
                log_warn "  3. System was manually booted into wrong slot — reboot into @${CURRENT_SLOT} or run --rollback"
                log_warn "To force update from currently running @${booted} regardless: run --force"
                exit 0
            else
                log_error "SLOT MISMATCH: marker says @${CURRENT_SLOT} but running @${booted}"
                log_error "A deployment_pending flag also exists — the previous deploy may be incomplete or interrupted"
                die "Run --rollback to restore a clean state, or --force to override and update from @${booted}"
            fi
        fi
    fi

    log_success "Boot slot validated: @${booted}"
    if [[ "$CURRENT_SLOT" == "blue" ]]; then
        CANDIDATE_SLOT="green"
    else
        CANDIDATE_SLOT="blue"
    fi
    log "Active slot: @${CURRENT_SLOT} | Update target (candidate): @${CANDIDATE_SLOT}"
}

# Shrink (or drop) /swap/swapfile so MIN_FREE_SPACE_MB is free. Only when
# its contents fit in free RAM (swapoff must not fail or thrash). <free_mb>
reclaim_swap_space() {
    local free_mb="$1" file=/swap/swapfile size_mb need new used_kb avail_kb
    size_mb=$(( $(stat -c %s "$file") / 1048576 ))
    need=$(( MIN_FREE_SPACE_MB - free_mb ))
    (( need < size_mb )) || { log_warn "Even without the ${size_mb}MB swapfile there is not enough space"; return 1; }
    new=$(( size_mb - need - 1024 ))          # 1 GB margin
    (( new < 1024 )) && new=0                  # too small to be worth keeping
    used_kb=$(awk -v f="$file" '$1 == f {print $4}' /proc/swaps 2>/dev/null || true)
    avail_kb=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
    if (( ${used_kb:-0} + 262144 > avail_kb )); then
        log_warn "Swapfile holds $(( ${used_kb:-0} / 1024 ))MB and only $(( avail_kb / 1024 ))MB RAM is free - not shrinking it now"
        return 1
    fi
    if [[ "${DRY_RUN}" == "yes" ]]; then
        log_warn "[DRY-RUN] Would shrink the swapfile ${size_mb}MB -> ${new}MB to make room for the update"
        # Nothing was freed, so let check_space count what a real run would free
        DRY_RUN_RECLAIMED_MB=$(( size_mb - new ))
        return 0
    fi
    log_warn "Shrinking the swapfile ${size_mb}MB -> ${new}MB to make room for the update (zram still provides swap)"
    if [[ -n "$used_kb" ]]; then
        swapoff "$file" || { log_warn "swapoff failed - keeping the swapfile"; return 1; }
    fi
    rm -f "$file"
    sync -f /swap 2>/dev/null || true   # Btrfs: df only moves once the transaction commits
    if (( new > 0 )); then
        create_swapfile "$file" "$new" "$(( $(df --output=avail /swap | tail -1) / 1024 ))" \
            && { swapon "$file" 2>/dev/null || log_warn "swapon failed - zram still provides swap"; }
        sync -f /swap 2>/dev/null || true
    fi
    return 0
}

check_space() {
    log_section "Disk Space Check"

    if ! mountpoint -q /data 2>/dev/null && ! [ -d /data ]; then
        die "/data is not available — cannot check disk space. Ensure the data subvolume is mounted."
    fi
    local free_mb
    free_mb=$(( $(df --output=avail "/data" | tail -1) / 1024 ))
    log "Available space: ${free_mb}MB | Required: ${MIN_FREE_SPACE_MB}MB"

    # Installs from ISOs before the swap cap (<= 2026.09.21) made the
    # swapfile as large as RAM: on a minimum-size disk the first update then
    # never had room (28 GB disk: 8230 MB free, 10240 needed). Give the
    # update the space from the swapfile instead; zram still provides swap.
    if (( free_mb < MIN_FREE_SPACE_MB )) && [[ -f /swap/swapfile ]]; then
        DRY_RUN_RECLAIMED_MB=0
        reclaim_swap_space "$free_mb" || true
        free_mb=$(( $(df --output=avail "/data" | tail -1) / 1024 + DRY_RUN_RECLAIMED_MB ))
        log "Available space now: ${free_mb}MB"
    fi

    (( free_mb >= MIN_FREE_SPACE_MB )) || \
        die "Not enough disk space: ${free_mb}MB available, ${MIN_FREE_SPACE_MB}MB required. Run --cleanup to remove old downloads and backups, then try again."

    log_success "Sufficient disk space available"
    run_cmd mkdir -p "$DOWNLOAD_DIR"
}

fetch_update() {
    log_section "Update Check"

    local sf_url="https://sourceforge.net/projects/shanios/files/${LOCAL_PROFILE}/${UPDATE_CHANNEL}.txt"
    local r2_path="${LOCAL_PROFILE}/${UPDATE_CHANNEL}.txt"
    local temp
    temp=$(mktemp /run/shanios-fetchupdate.XXXXXX)

    log "Fetching latest version info from ${UPDATE_CHANNEL} channel..."
    download_from_r2 "$r2_path" "$temp" 1 || \
        download_file "$sf_url" "$temp" 1 || { rm -f "$temp"; die "Failed to fetch version manifest — check your internet connection"; }

    IMAGE_NAME=$(tr -d '[:space:]' < "$temp")
    rm -f "$temp"

    # No branch segment in the filename anymore — it's tracked by the
    # latest.txt/<channel>.txt pointers instead.
    [[ "$IMAGE_NAME" =~ ^shanios-([0-9]+)-([a-z0-9_-]+)\.zst$ ]] || die "Version manifest has unexpected format: ${IMAGE_NAME}"

    REMOTE_VERSION="${BASH_REMATCH[1]}"
    REMOTE_PROFILE="${BASH_REMATCH[2]}"
    # The manifest filename carries the branch segment
    # (shanios-20260918-stable-gnome.zst), but the artifact DIRECTORY on both
    # backends is the bare profile (gnome/, plasma/, …) — confirmed live via
    # curl against both downloads.shani.dev and sourceforge.net:
    #   gnome/20260918/...        -> 200 (both backends)
    #   stable-gnome/20260918/... -> 404 (both backends)
    # Strip the known "stable-" branch prefix here so REMOTE_PROFILE is the
    # bare profile for EVERY downstream use — not just the download URLs,
    # but also the profile-mismatch comparison against LOCAL_PROFILE (which
    # /etc/shani-profile stores bare, e.g. "gnome") and the version log.
    # `${REMOTE_PROFILE#stable-}` is a no-op when the manifest is already
    # bare (e.g. shanios-20260918-gnome.zst), so it handles both forms.
    REMOTE_PROFILE="${REMOTE_PROFILE#stable-}"

    log "Remote version: v${REMOTE_VERSION} (${REMOTE_PROFILE})"
    log "Local  version: v${LOCAL_VERSION} (${LOCAL_PROFILE})"
    if [[ "$REMOTE_PROFILE" != "$LOCAL_PROFILE" ]]; then
        log_warn "Profile mismatch: local=${LOCAL_PROFILE}, remote=${REMOTE_PROFILE} — update may change system profile"
    fi

    if (( REMOTE_VERSION < LOCAL_VERSION )); then
        log_warn "Remote version (v${REMOTE_VERSION}) is older than local (v${LOCAL_VERSION})"
        if [[ "${FORCE_UPDATE:-no}" != "yes" ]]; then
            log_success "System is newer than remote — no update needed"
            touch "${STATE_DIR}/skip-deployment"
            return 0
        fi
        log_warn "Proceeding with downgrade to v${REMOTE_VERSION} due to --force"
    fi

    (( REMOTE_VERSION > LOCAL_VERSION )) && { log_success "Update available: v${LOCAL_VERSION} → v${REMOTE_VERSION}"; return 0; }

    log "Local and remote versions match (v${REMOTE_VERSION})"
    mkdir -p "$MOUNT_DIR"
    safe_mount "$ROOT_DEV" "$MOUNT_DIR" "subvolid=5"
    # Self-clear: a RETURN trap re-fires on every ANCESTOR function's return
    # too, not just this one's, until cleared (live-confirmed elsewhere in
    # this codebase — MOUNT_DIR being global here means this wasn't crashing,
    # but a stale trap firing mid-flow could still unmount it while a later
    # phase is actively using it).
    trap 'safe_umount "$MOUNT_DIR" 2>/dev/null || force_umount_all "$MOUNT_DIR" || true; trap - RETURN' RETURN

    if ! btrfs_subvol_exists "$MOUNT_DIR/@${CANDIDATE_SLOT}"; then
        log "Candidate slot @${CANDIDATE_SLOT} does not exist — will recreate it from the system image"
        return 0
    fi

    if [[ "${FORCE_UPDATE:-no}" == "yes" ]]; then
        log "Redeploying v${REMOTE_VERSION} due to --force"
        return 0
    fi
    log_success "System is up to date (v${LOCAL_VERSION})"
    touch "${STATE_DIR}/skip-deployment"
    return 0
}

#####################################
### Differential Download (zsync2)###
#####################################

# try_zsync2_download ZSYNC_URL OUTPUT_PATH
#
# Attempts to reconstruct OUTPUT_PATH by fetching only the blocks that
# differ from a local seed file, via zsync2's control-file protocol. The
# seed is any other shanios-*.zst already sitting in DOWNLOAD_DIR — normally
# the previous cycle's image, which cleanup_downloads() deliberately keeps
# around as the single most-recent download.
#
# This is purely an optimization layered on top of the existing pipeline,
# not a trusted alternative to it: zsync2 is an experimental, upstream-alpha
# tool, so ANY failure here — missing binary, no local seed, timeout,
# non-zero exit, empty output — just returns 1 and the caller falls straight
# through to the normal full-download loop. Whatever ends up at OUTPUT_PATH,
# whether reconstructed by zsync2 or fetched whole by aria2c/wget/curl, still
# goes through the exact same unconditional SHA256 + GPG verification
# afterward — this function is never allowed to be the thing that decides a
# file is trustworthy.
try_zsync2_download() {
    local zsync_url="$1" output="$2"

    command -v zsync2 &>/dev/null || { log_verbose "zsync2 not installed — skipping differential attempt"; return 1; }

    local -a seed_args=()
    local seed
    local largest_seed=""
    local largest_size=0
    while IFS= read -r seed; do
        [[ -n "$seed" && -s "$seed" ]] || continue
        local s
        s=$(get_file_size "$seed")
        if (( s > largest_size )); then
            largest_size=$s
            largest_seed="$seed"
        fi
        seed_args+=(--seed-file "$seed")
    done < <(find "$DOWNLOAD_DIR" -maxdepth 1 -type f -name "shanios-*.zst" \
        ! -name "$(basename "$output")" 2>/dev/null)

    if [[ ${#seed_args[@]} -eq 0 ]]; then
        log_verbose "zsync2: no local seed image found in ${DOWNLOAD_DIR} — skipping differential attempt"
        return 1
    fi

    # Skip zsync2 for very large seed files (>2GB) — reading the entire seed to
    # compute rolling checksums is slower than parallel full download from R2.
    # aria2c with 4 connections saturates bandwidth much faster than zsync2's
    # single-threaded seed processing on HDDs.
    if (( largest_size > 2147483648 )); then
        log_verbose "zsync2: seed file $(basename "$largest_seed") is $(format_bytes "$largest_size") — skipping differential, using parallel full download"
        return 1
    fi

    log "Attempting differential download via zsync2 (seed: $(basename "$largest_seed"))..."
    local tmp_output="${output}.zsync2.tmp"
    rm -f "$tmp_output"

    # --force-update: skip zsync2's own "check for changes" pass and go
    # straight to seeding + fetch — we already know a new version exists
    # (that's why download_update was called at all), and without this flag
    # zsync2 can exit 0 without ever writing OUTPUT_PATH.
    # --foreground: zsync2 draws its progress on the terminal (see the extraction)
    if timeout --foreground 3600 zsync2 --force-update "${seed_args[@]}" --output "$tmp_output" "$zsync_url" \
        && [[ -s "$tmp_output" ]]; then
        mv "$tmp_output" "$output"
        log_success "zsync2 differential download complete: $(format_bytes "$(get_file_size "$output")")"
        return 0
    fi

    log_verbose "zsync2 attempt did not produce a complete file — falling back to full download"
    rm -f "$tmp_output"
    return 1
}

# verify_license CHANNEL
#   Free channels (latest/stable) need no license. Paid channels require
#   /etc/shani-license: a JWT whose payload grants the channel and carries a
#   non-expired 'exp' (90-day grace before lockout — never brick a running
#   fleet over billing).
verify_license() {
    local channel="$1"
    case "$channel" in
        latest|stable|"") return 0 ;;
    esac

    if [[ ! -f "$LICENSE_FILE" ]]; then
        log_error "Channel '$channel' requires a license but ${LICENSE_FILE} is missing"
        log_error "Obtain a license at https://shani.dev/pricing or switch to a free channel"
        return 1
    fi

    local payload_b64 payload_json exp now
    payload_b64=$(cut -d. -f2 "$LICENSE_FILE" 2>/dev/null)
    case $((${#payload_b64} % 4)) in
        2) payload_b64="${payload_b64}==" ;;
        3) payload_b64="${payload_b64}="  ;;
    esac
    payload_json=$(printf '%s' "$payload_b64" | tr '_-' '/+' | base64 -d 2>/dev/null)

    exp=$(printf '%s' "$payload_json" | grep -oE '"exp"[[:space:]]*:[[:space:]]*[0-9]+' | head -1 | grep -oE '[0-9]+$')
    now=$(date +%s)
    local grace=$((90 * 86400))
    if [[ -z "$exp" || "$now" -gt $((exp + grace)) ]]; then
        log_error "License invalid or expired for paid channel '$channel'"
        log_error "Obtain a renewed license at https://shani.dev/pricing"
        return 1
    fi

    if ! printf '%s' "$payload_json" | grep -q "\"${channel}\""; then
        log_error "License does not grant channel '${channel}'"
        return 1
    fi

    log_verbose "License OK for paid channel '${channel}'"
    return 0
}

download_update() {
    log_section "Download Phase"

    validate_nonempty "$IMAGE_NAME" "IMAGE_NAME"
    validate_nonempty "$REMOTE_PROFILE" "REMOTE_PROFILE"
    validate_nonempty "$REMOTE_VERSION" "REMOTE_VERSION"

    local image="${DOWNLOAD_DIR}/${IMAGE_NAME}"
    local marker="${image}.verified"
    local sha="${image}.sha256"
    local asc="${image}.asc"

    # Check cache
    if [[ -f "$marker" && -f "$image" ]]; then
        local existing_size
        existing_size=$(get_file_size "$image")
        if (( existing_size > 0 )); then
            log_success "Using verified cached image: ${IMAGE_NAME} ($(format_bytes "$existing_size"))"
            return 0
        fi
        rm -f "$marker" "$image" "$sha" "$asc" "${image}.aria2"
    fi

    # Keep control files for resume - only clean orphaned temp files
    rm -f "${image}.tmp"

    [[ "${DRY_RUN}" == "yes" ]] && return 0

    # Paid-channel licensing gate (latest/stable always pass)
    verify_license "${UPDATE_CHANNEL:-stable}" \
        || die "Licensing prevents downloading channel '${UPDATE_CHANNEL:-stable}'"

    # URLs
    local sf_base="https://sourceforge.net/projects/shanios/files"
    # REMOTE_PROFILE is parsed from the image FILENAME and is the bare profile
    # (gnome, plasma, …). Both R2 and SourceForge store artifacts under that
    # same bare directory — verified live against both backends — so it is
    # reused directly for every URL below. (A branch-prefixed directory like
    # stable-gnome/ does not exist on either backend and 404s, which silently
    # falls the whole download back to the other backend.)
    local sha_url="${sf_base}/${REMOTE_PROFILE}/${REMOTE_VERSION}/${IMAGE_NAME}.sha256/download"
    local asc_url="${sf_base}/${REMOTE_PROFILE}/${REMOTE_VERSION}/${IMAGE_NAME}.asc/download"

    # Try R2 first, fall back to SourceForge mirror
    local r2_image_path="${REMOTE_PROFILE}/${REMOTE_VERSION}/${IMAGE_NAME}"
    local r2_image_url="${R2_BASE_URL}/${r2_image_path}"
    local use_r2=0

    if [[ -n "${R2_BASE_URL:-}" ]]; then
        log "Checking primary download server (R2)..."
        local r2_size
        r2_size=$(get_remote_file_size "$r2_image_url")
        if (( r2_size > MIN_FILE_SIZE )); then
            log_success "Primary server available — image size: $(format_bytes "$r2_size")"
            use_r2=1
        else
            log_verbose "Primary server unavailable or returned unexpected size, falling back to SourceForge mirror"
        fi
    fi

    # Mirror discovery (SourceForge fallback)
    local mirror_url=""
    if (( use_r2 == 0 )); then
        log "Discovering SourceForge mirror for download..."
        mirror_url=$(get_mirror_url "shanios" "${REMOTE_PROFILE}/${REMOTE_VERSION}" "$IMAGE_NAME")
        mirror_url=$(echo "$mirror_url" | tail -1 | tr -d '\r\n' | xargs)
        [[ -z "$mirror_url" || ! "$mirror_url" =~ ^https?://[a-zA-Z0-9] ]] && die "Could not find a valid download mirror — check your internet connection and try again"
        log "Using mirror: ${mirror_url}"
    fi

    # Get expected size
    log_verbose "Checking remote image size..."
    local active_url expected_size
    if (( use_r2 )); then
        active_url="$r2_image_url"
    else
        active_url="$mirror_url"
    fi
    expected_size=$(get_remote_file_size "$active_url")
    (( expected_size > 0 )) && log "Expected: $(format_bytes "$expected_size")"

    # Check for existing partial download
    if [[ -f "$image" ]]; then
        local current_size
        current_size=$(get_file_size "$image")
        if (( current_size > 0 )); then
            log "Found partial download: $(format_bytes "$current_size")"
            if (( expected_size > 0 )); then
                if (( current_size >= expected_size )); then
                    log "Existing file matches expected size — skipping download, will verify integrity"
                elif (( current_size < expected_size )); then
                    log "Will resume from $(format_bytes "$current_size")"
                fi
            else
                log_warn "Cannot determine expected image size from server — will attempt resume and validate after"
            fi
        fi
    fi

    local download_success=0
    local global_attempt=0
    local max_global_attempts=5
    local current_mirror="$mirror_url"

    # Try a differential fetch before the full-download loop. Only makes
    # sense against R2 — the .zsync control file's embedded target URL is
    # always R2 (see build-base-image.sh), so attempting this while falling
    # back to the SourceForge mirror would just fail identically for a
    # worse reason. Skipped entirely if a download for this exact image is
    # already partially in flight — resuming that takes priority.
    if (( use_r2 )) && [[ ! -f "$image" ]]; then
        try_zsync2_download "${r2_image_url}.zsync" "$image" && download_success=1
    fi

    while (( download_success == 0 && global_attempt < max_global_attempts )); do
        global_attempt=$((global_attempt + 1))
        log "Download attempt ${global_attempt}/${max_global_attempts}"

        local dl_url
        (( use_r2 )) && dl_url="$r2_image_url" || dl_url="$mirror_url"
        log_verbose "Downloading from: ${dl_url}"

        # SourceForge doesn't reliably support resume — clear partial before each attempt
        if [[ "$dl_url" != *"downloads.shani.dev"* ]]; then
            [[ -f "$image" ]] && {
                log_verbose "Clearing partial SF download (no resume support)"
                rm -f "$image" "${image}.aria2"
            }
        fi

        if download_file "$dl_url" "$image" 0 "$expected_size"; then
            if [[ ! -f "$image" ]] || [[ ! -s "$image" ]]; then
                log_warn "Download attempt ${global_attempt} produced no output file — server may have rejected the request"
                sleep 5
                continue
            fi

            local current_size
            current_size=$(get_file_size "$image")
            log_verbose "Downloaded: $(format_bytes "$current_size")"

            # Check if download is complete
            if (( expected_size > 0 )); then
                if (( current_size < expected_size )); then
                    log_warn "Download incomplete: $(format_bytes "$current_size") / $(format_bytes "$expected_size")"
                    log "Will retry to resume..."
                    sleep 5
                    continue
                elif (( current_size > expected_size )); then
                    log_error "Download too large: $(format_bytes "$current_size") > $(format_bytes "$expected_size")"
                    rm -f "$image" "${image}.aria2"
                    sleep 5
                    continue
                fi
            fi

            download_success=1
            log_success "Downloaded: $(format_bytes "$current_size")"
            break
        fi

        log_warn "Download attempt ${global_attempt} failed"

        # Try mirror rediscovery every 2 failures
        if (( global_attempt % 2 == 0 && global_attempt < max_global_attempts )); then
            # If R2 was failing, fall back to SourceForge
            if (( use_r2 )); then
                log_warn "Primary server failing after ${global_attempt} attempts — switching to SourceForge mirror..."
                use_r2=0
                rm -f "$DOWNLOAD_DIR/mirror.url"
                mirror_url=$(get_mirror_url "shanios" "${REMOTE_PROFILE}/${REMOTE_VERSION}" "$IMAGE_NAME")
                mirror_url=$(echo "$mirror_url" | tail -1 | tr -d '\r\n' | xargs)
                continue
            fi
            log "Rediscovering download mirror (attempt ${global_attempt})..."
            rm -f "$DOWNLOAD_DIR/mirror.url"

            local new_mirror
            new_mirror=$(get_mirror_url "shanios" "${REMOTE_PROFILE}/${REMOTE_VERSION}" "$IMAGE_NAME")
            new_mirror=$(echo "$new_mirror" | tail -1 | tr -d '\r\n' | xargs)

            if [[ -n "$new_mirror" && "$new_mirror" =~ ^https?://[a-zA-Z0-9] ]]; then
                if [[ "$new_mirror" != "$current_mirror" ]]; then
                    log "Switched to new mirror: ${new_mirror}"
                    current_mirror="$new_mirror"
                fi
                mirror_url="$new_mirror"
                expected_size=$(get_remote_file_size "$mirror_url")
            else
                log_warn "Mirror rediscovery failed — continuing with current mirror: ${current_mirror}"
            fi
        fi

        if (( global_attempt < max_global_attempts )); then
            local delay
            delay=$((5 + global_attempt * 5))
            log "Retrying in ${delay}s..."
            sleep "$delay"
        fi
    done

    if [[ $download_success -eq 0 ]]; then
        rm -f "$image" "${image}.aria2"
        die "Download failed after $max_global_attempts attempts — check your internet connection or try again later"
    fi

    validate_download "$image" "$expected_size" || {
        rm -f "$image" "${image}.aria2"
        die "Downloaded image failed validation — it may be incomplete or corrupt. Restarting will retry the download."
    }

    log "Downloading verification files (SHA256 + GPG signature)..."
    download_from_r2 "${r2_image_path}.sha256" "$sha" 1 || \
        download_file "$sha_url" "$sha" 1 || {
            rm -f "$image" "${image}.aria2"
            die "Failed to download SHA256 checksum file"
        }
    download_from_r2 "${r2_image_path}.asc" "$asc" 1 || \
        download_file "$asc_url" "$asc" 1 || {
            rm -f "$image" "$sha" "${image}.aria2"
            die "Failed to download GPG signature file"
        }

    log "Verifying image integrity..."
    if ! { verify_sha256 "$image" "$sha" && verify_gpg "$image" "$asc"; }; then
        rm -f "$image" "$sha" "$asc" "${image}.aria2"
        die "Image verification failed — the download may be corrupt or tampered with"
    fi

    # Clean up all control files on successful verification
    rm -f "$DOWNLOAD_DIR/mirror.url" "${image}.aria2"
    touch "$marker"
    log_success "Download and verification complete"
}

# A snapshot of /home taken before the update writes anything. Never fatal:
# the update does not touch /home, so refusing to update because the insurance
# could not be issued would be worse than the risk it covers. The helper
# reports 0 taken / 10 skipped / 11 failed; see scripts/shani-snapshot-home.sh.
take_predeploy_home_snapshot() {
    if [[ "${HOME_SNAPSHOT}" != "yes" ]]; then
        log "Pre-deploy /home snapshot disabled (deploy_home_snapshot=no / --no-home-snapshot)"
        return 0
    fi
    if [[ "${DRY_RUN}" == "yes" ]]; then
        log "[DRY-RUN] Would snapshot /home before deploying"
        return 0
    fi
    if [[ ! -x "$SNAPSHOT_HOME_SCRIPT" ]]; then
        log_warn "No pre-deploy /home snapshot — ${SNAPSHOT_HOME_SCRIPT} is not installed"
        return 0
    fi

    local out rc=0 line
    out=$(SHANI_SNAPSHOT_KEEP="$HOME_SNAPSHOT_KEEP" "$SNAPSHOT_HOME_SCRIPT" 2>&1) || rc=$?
    while IFS= read -r line; do
        [[ -n "$line" ]] && log "  home snapshot: ${line}"
    done <<< "$out"
    case "$rc" in
        0)  log_success "Pre-deploy snapshot of /home taken (newest ${HOME_SNAPSHOT_KEEP} kept)" ;;
        10) log_warn "Pre-deploy /home snapshot skipped — ${out//$'\n'/; }" ;;
        *)  log_warn "Pre-deploy /home snapshot FAILED (exit ${rc}) — ${out//$'\n'/; }; continuing; the update does not touch /home" ;;
    esac
    return 0
}

deploy_update() {
    log_section "Deployment Phase"

    # Insurance first, before the mount: this is the only thing here that
    # protects the files the update does not replace, and a machine that
    # fails a later step should still have a same-minute copy of /home.
    take_predeploy_home_snapshot

    mkdir -p "$MOUNT_DIR"
    safe_mount "$ROOT_DEV" "$MOUNT_DIR" "subvolid=5"
    # Self-clear: a RETURN trap re-fires on every ANCESTOR function's return
    # too, not just this one's, until cleared (live-confirmed elsewhere in
    # this codebase — MOUNT_DIR being global here means this wasn't crashing,
    # but a stale trap firing mid-flow could still unmount it while a later
    # phase is actively using it).
    trap 'safe_umount "$MOUNT_DIR" 2>/dev/null || force_umount_all "$MOUNT_DIR" || true; trap - RETURN' RETURN

    if findmnt -S "$ROOT_DEV" -o TARGET,OPTIONS | grep -qE "subvol=/@${CANDIDATE_SLOT}([^a-zA-Z]|$)"; then
        die "Candidate slot @${CANDIDATE_SLOT} is currently mounted — cannot deploy to an active mount"
    fi

    # SAFETY: confirm candidate is not the booted slot before any destructive operation.
    local deploy_booted
    deploy_booted=$(get_booted_subvol)
    if [[ "$CANDIDATE_SLOT" == "$deploy_booted" ]]; then
        safe_umount "$MOUNT_DIR"
        die "SAFETY ABORT: @${CANDIDATE_SLOT} is the currently booted slot — refusing to overwrite a running system"
    fi

    # Backup only — do NOT delete candidate yet. Deletion happens after extraction
    # succeeds so power failure during extraction leaves @CANDIDATE_SLOT intact.
    if btrfs_subvol_exists "$MOUNT_DIR/@${CANDIDATE_SLOT}"; then
        BACKUP_NAME="${CANDIDATE_SLOT}_backup_$(date +%Y%m%d%H%M%S)"
        log "Creating safety backup of @${CANDIDATE_SLOT} → @${BACKUP_NAME}"
        run_cmd btrfs subvolume snapshot "$MOUNT_DIR/@${CANDIDATE_SLOT}" "$MOUNT_DIR/@${BACKUP_NAME}" || \
            { safe_umount "$MOUNT_DIR"; die "Backup snapshot failed — aborting to protect your system"; }

        # Arm the emergency rollback trap now that CANDIDATE_SLOT and BACKUP_NAME
        # are both set and a real backup snapshot exists on disk.
        # Any subsequent die() or unhandled error will invoke restore_candidate.
        # EXIT trap catches die() which calls exit 1 directly (ERR does not fire on exit).
        trap 'restore_candidate' ERR
        trap '[[ $? -ne 0 ]] && restore_candidate' EXIT
    fi

    local temp="$MOUNT_DIR/temp_update"
    if btrfs_subvol_exists "$temp"; then
        log_verbose "Removing leftover temp_update subvolume from previous run..."
        # || log_warn, not bare: btrfs_subvolume_delete_safe propagates a real
        # delete failure (busy subvolume, bees race, I/O hiccup), and being the
        # final member of its && list (or a bare statement) it is NOT exempt
        # from set -e -- an unguarded failure here would abort before the
        # extraction workspace is even created, with no diagnostic.
        btrfs_subvol_exists "$temp/shanios_base" && \
            { btrfs_subvolume_delete_safe "$temp/shanios_base" || log_warn "Could not delete leftover temp_update/shanios_base — will be cleaned on next deploy"; }
        btrfs_subvolume_delete_safe "$temp" || log_warn "Could not delete leftover temp_update — will be cleaned on next deploy"
        btrfs_sync "$MOUNT_DIR"
    fi

    log "Creating extraction workspace..."
    run_cmd btrfs subvolume create "$temp"

    log "Extracting system image into @${CANDIDATE_SLOT} (this may take a few minutes)..."
    if [[ "${DRY_RUN}" == "yes" ]]; then
        log "[DRY-RUN] Would extract"
    else
        local start
        start=$(date +%s)
        # --foreground: without it timeout runs zstd in a background process
        # group, and a background process that writes to the terminal (zstd's
        # progress on stderr) is stopped by SIGTTOU - nothing continues it, so
        # the pipe stayed empty until the timeout (0 B for 30 min, the
        # 2026-12-04 promotion gates). -q and </dev/null keep zstd off the
        # terminal altogether; pv shows the progress.
        if (( HAS_PV )); then
            timeout --foreground "$EXTRACTION_TIMEOUT" zstd -q -d --long=31 -T0 "$DOWNLOAD_DIR/$IMAGE_NAME" -c </dev/null | \
                pv -p -t -e -r -b | btrfs receive "$temp" || {
                # || true: already in the extraction-failure cleanup path (about
                # to die() with a clear message below) -- a cleanup failure here
                # must not silently abort via set -e before that message runs.
                btrfs_subvol_exists "$temp/shanios_base" && { btrfs_subvolume_delete_safe "$temp/shanios_base" || true; }
                btrfs_subvolume_delete_safe "$temp" || true
                btrfs_sync "$MOUNT_DIR"
                safe_umount "$MOUNT_DIR"
                die "Extraction failed or timed out (limit: ${EXTRACTION_TIMEOUT}s) — image may be corrupt, try re-downloading"
            }
        else
            timeout --foreground "$EXTRACTION_TIMEOUT" zstd -q -d --long=31 -T0 "$DOWNLOAD_DIR/$IMAGE_NAME" -c </dev/null | \
                btrfs receive "$temp" || {
                # || true: already in the extraction-failure cleanup path (about
                # to die() with a clear message below) -- a cleanup failure here
                # must not silently abort via set -e before that message runs.
                btrfs_subvol_exists "$temp/shanios_base" && { btrfs_subvolume_delete_safe "$temp/shanios_base" || true; }
                btrfs_subvolume_delete_safe "$temp" || true
                btrfs_sync "$MOUNT_DIR"
                safe_umount "$MOUNT_DIR"
                die "Extraction failed or timed out (limit: ${EXTRACTION_TIMEOUT}s) — image may be corrupt, try re-downloading"
            }
        fi
        log_success "Extracted in $(($(date +%s) - start))s"
    fi

    # Extraction succeeded — now safe to replace candidate.
    if btrfs_subvol_exists "$MOUNT_DIR/@${CANDIDATE_SLOT}"; then
        CANDIDATE_MODIFIED="yes"
        run_cmd btrfs property set -f -ts "$MOUNT_DIR/@${CANDIDATE_SLOT}" ro false
        run_cmd btrfs_subvolume_delete_safe "$MOUNT_DIR/@${CANDIDATE_SLOT}"
        btrfs_sync "$MOUNT_DIR"
    fi

    log_verbose "Replacing @${CANDIDATE_SLOT} with extracted snapshot..."
    run_cmd btrfs subvolume snapshot "$temp/shanios_base" "$MOUNT_DIR/@${CANDIDATE_SLOT}"
    CANDIDATE_MODIFIED="yes"
    run_cmd btrfs property set -f -ts "$MOUNT_DIR/@${CANDIDATE_SLOT}" ro true

    if [[ "${DRY_RUN}" == "no" ]]; then   # a dry run created no temp_update
        btrfs_subvol_exists "$temp/shanios_base" && \
            { btrfs_subvolume_delete_safe "$temp/shanios_base" || log_warn "Could not delete temp_update/shanios_base — will be cleaned on next deploy"; }
        btrfs_subvolume_delete_safe "$temp" || log_warn "Could not delete temp_update — will be cleaned on next deploy"
        btrfs_sync "$MOUNT_DIR"
    fi

    [[ "${DRY_RUN}" == "no" ]] && touch "$DEPLOY_PENDING"
    if [[ "${DRY_RUN}" == "yes" ]]; then
        log "[DRY-RUN] Would deploy v${REMOTE_VERSION} to @${CANDIDATE_SLOT}"
    else
        log_success "Image deployed to @${CANDIDATE_SLOT} (v${REMOTE_VERSION}) — pending finalization"
    fi
}

finalize_update() {
    log_section "Finalization"
    [[ "${DRY_RUN}" == "yes" ]] && return 0

    # Arm emergency rollback trap — ERR traps do not propagate across function
    # call boundaries so finalize_update must re-arm after deploy_update returns.
    # EXIT catches die() which calls exit 1 directly (ERR does not fire on exit).
    # The three critical steps below also call restore_candidate explicitly so
    # rollback is guaranteed even if the trap is displaced by a nested function.
    trap 'restore_candidate' ERR
    trap '[[ $? -ne 0 ]] && restore_candidate' EXIT

    run_migrations || { log_warn "Migrations had warnings — continuing"; }
    verify_and_create_subvolumes || { restore_candidate; return 1; }
    generate_uki "$CANDIDATE_SLOT"  || { restore_candidate; return 1; }
    finalize_boot_entries "$CANDIDATE_SLOT" "$CURRENT_SLOT" || { restore_candidate; return 1; }

    mkdir -p /data
    echo "$CURRENT_SLOT" > /data/previous-slot || die "Failed to write previous-slot"
    echo "$CANDIDATE_SLOT" > /data/current-slot || die "Failed to write current-slot"
    log_verbose "Slot markers written: current=@${CANDIDATE_SLOT}, previous=@${CURRENT_SLOT}"

    # Profile swap: if this deploy was started with --profile, the running
    # system's identity now follows the deployed profile. Written only after
    # the slot markers flip, so a failed deploy leaves identity untouched.
    if [[ -n "${PROFILE_OVERRIDE:-}" ]]; then
        if printf '%s\n' "$PROFILE_OVERRIDE" > /etc/shani-profile 2>/dev/null; then
            log "Profile identity updated: ${PROFILE_OVERRIDE}"
        else
            log_warn "Could not write /etc/shani-profile — profile identity not updated"
        fi
    fi

    if rm -f "$DEPLOY_PENDING"; then
        log_verbose "Deployment pending flag cleared"
    else
        log_warn "Failed to remove deployment pending flag"
    fi

    # Write reboot-needed marker: Shani Cassini's agent offers the restart
    # to the desktop session. pkexec strips DISPLAY/WAYLAND_DISPLAY so we cannot
    # call notify-send here reliably. The marker stores the deployed version so
    # the dialog can show what was installed.
    # /run is tmpfs — the file is cleared automatically on the next reboot,
    # so no explicit cleanup is needed when the user reboots into the new slot.
    mkdir -p /run/shanios && chmod 755 /run/shanios
    if echo "$REMOTE_VERSION" > "$REBOOT_NEEDED_FILE"; then
        chmod 644 "$REBOOT_NEEDED_FILE" || true
    else
        log_warn "Failed to write reboot-needed marker"
    fi
    log_verbose "Reboot-needed marker written: ${REBOOT_NEEDED_FILE}"

    # Write persistent marker so shani-user-setup runs after reboot into the
    # new slot. The .path unit watches /etc/passwd and /etc/skel, but skel
    # lives on the read-only root — inotify will not fire after a slot switch.
    # This marker is checked by shani-user-setup.service on boot and cleared
    # after a successful run.
    mkdir -p /data
    if touch /data/user-setup-needed; then
        chmod 644 /data/user-setup-needed || true
    else
        log_warn "Failed to write user-setup-needed marker"
    fi
    log_verbose "user-setup-needed marker written — shani-user-setup will run after reboot"

    # Both traps armed at the top of this function must be cleared together:
    # the EXIT trap re-runs restore_candidate on ANY nonzero exit from this
    # point on, including a bare failing command under `set -e` (e.g.
    # schedule_reboot_timer() legitimately returning 1 when AUTO_REBOOT is
    # misconfigured) that has nothing to do with the deploy itself. Past this
    # point the deploy has already succeeded (slot markers flipped above) --
    # rolling back here would delete the just-deployed candidate while the
    # markers still claim it's current, a broken, unbootable-looking state.
    trap - ERR
    trap - EXIT
    set +e

    # Ensure clean mount state before maintenance
    if is_mounted "$MOUNT_DIR"; then
        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
    fi

    mkdir -p "$MOUNT_DIR"
    if mount -o subvolid=5 "$ROOT_DEV" "$MOUNT_DIR" 2>/dev/null; then
        cleanup_old_backups || log_verbose "Backup cleanup warnings"
        safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
    else
        log_verbose "Could not mount root filesystem for post-deploy maintenance — skipping backup cleanup"
    fi

    cleanup_downloads || log_verbose "Download cleanup warnings"

    # Deploy is fully complete — do not re-arm restore_candidate.
    # Any failure in the summary section must not trigger a rollback.
    set -e

    local total_time
    total_time=$(( $(date +%s) - DEPLOYMENT_START_TIME ))
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "  Deployment successful!"
    log "  Next boot will load: @${CANDIDATE_SLOT} (v${REMOTE_VERSION})"
    log "  Current slot:        @${CURRENT_SLOT} (still running)"
    log "  Total time:          $(format_duration "$total_time")"
    log "  Please reboot to switch to the updated slot"
    log "  Tip: run with --optimize to reclaim disk space via deduplication"
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    # Desktop notification comes from Shani Cassini's agent, which reads the
    # reboot-needed marker above — pkexec strips DISPLAY so notify-send here
    # would silently fail.

    # the deploy has succeeded; a reboot timer that can't be armed is
    # already warned about and must not turn that into exit 1
    schedule_reboot_timer || true
}

#####################################
### Post-Deploy Reboot Timer      ###
#####################################

# schedule_reboot_timer — arm a one-shot systemd transient timer that reboots
# the machine after a successful deployment. Opt-in (AUTO_REBOOT=yes; the
# default is no — the deployed slot is fully ready immediately, rebooting
# promptly isn't required for correctness), and skipped entirely in
# --dry-run. The timer runs as its own unit outside this script's process
# tree, so it survives even if the shell exits, but it can still be
# cancelled by the user right up until it fires.
schedule_reboot_timer() {
    [[ "${AUTO_REBOOT}" == "yes" ]] || return 0

    if [[ "${DRY_RUN}" == "yes" ]]; then
        log "[DRY-RUN] Would schedule automatic reboot in ${AUTO_REBOOT_DELAY}s"
        return 0
    fi

    if ! command -v systemd-run &>/dev/null; then
        log_warn "systemd-run not found — cannot schedule automatic reboot; please reboot manually"
        return 1
    fi

    if ! [[ "${AUTO_REBOOT_DELAY}" =~ ^[0-9]+$ ]]; then
        log_warn "Invalid --auto-reboot delay '${AUTO_REBOOT_DELAY}' — must be a whole number of seconds; skipping auto-reboot"
        return 1
    fi

    # Clear out any previously armed timer from an earlier run so delays don't stack.
    systemctl stop shanios-auto-reboot.timer &>/dev/null || true

    if systemd-run --unit=shanios-auto-reboot \
        --on-active="${AUTO_REBOOT_DELAY}" \
        --description="Shani OS scheduled reboot after successful deployment" \
        systemctl reboot &>/dev/null; then
        log_success "Automatic reboot armed — system will reboot in $(format_duration "$AUTO_REBOOT_DELAY")"
        log "To cancel: systemctl stop shanios-auto-reboot.timer"
    else
        log_warn "Failed to schedule automatic reboot — please reboot manually"
        return 1
    fi
}

#####################################
### Channel Persistence           ###
#####################################

set_channel_persistent() {
    local chan="${1:-}"
    case "$chan" in
        stable|latest) ;;
        *) die "Invalid channel '${chan}' — must be 'stable' or 'latest'" ;;
    esac

    local current=""
    [[ -f "$CHANNEL_FILE" ]] && current=$(cat "$CHANNEL_FILE" 2>/dev/null | tr -d '[:space:]')

    if [[ "$current" == "$chan" ]]; then
        log "Channel already set to '${chan}' — no change"
        return 0
    fi

    echo "$chan" > "$CHANNEL_FILE" || die "Failed to write channel to ${CHANNEL_FILE}"
    chmod 0644 "$CHANNEL_FILE" || die "Failed to set permissions on ${CHANNEL_FILE}"

    log_success "Channel set to '${chan}' (was '${current:-unset}') — persisted to ${CHANNEL_FILE}"
    log "Next update will use the '${chan}' channel automatically"
}

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Options:
  -h, --help              Show help
  -r, --rollback          Booted into the newer system: make the previous one the default again
                          (nothing is deleted; reboot to use it). Booted into the older one after a
                          fallback: repair the other slot from its pre-update backup.
  -c, --cleanup           Manual cleanup
  -o, --optimize          Run manual deduplication (maintenance only; bees handles continuous dedup)
  -t, --channel <chan>    Update channel (latest|stable)
  -f, --force             Deploy even if version matches or boot mismatch
  --download-only         Fetch and verify the update image, then exit without deploying
  -d, --dry-run           Simulate
  -v, --verbose           Verbose output
  --set-channel           permanently set channel in /etc/shani-channel (latest|stable)
  --verify-existing       Verify current deployment integrity without updating
  --list-backups          List available rollback backups with timestamps
  --list-backups --json   ...as {"slots":[{slot,version,backups:[{name,created,size}]}]};
                          also reports each slot's own OS version. Needs root (mounts
                          subvolid=5). See list_backups_json() for the field contract.
  --channel-status        Show latest/stable versions available remotely
  --status --json         Machine-readable state (slots, version, channel, boot/recovery
                          markers); no root. See status_json() for the field contract.
  --status --check --json  ...plus the remote stable/latest and update_available
  --skip-self-update      Skip auto-update of shani-deploy
  --no-home-snapshot      Do not snapshot /home before deploying (default: snapshot,
                          newest 2 kept; also deploy_home_snapshot=no in shani.conf)
  --profile NAME          Deploy a different profile's image into the standby slot
                          (e.g. gnome -> plasma). Updates /etc/shani-profile on
                          success. Default: the installed profile
  --update-genefi         Download latest gen-efi from upstream and use it in the chroot (not installed to host)

Note: the new slot is fully deployed and bootable as soon as this script
finishes — rebooting promptly is not required. By default the system does
NOT reboot automatically; reboot whenever convenient to switch into it.
To opt into an automatic reboot ${AUTO_REBOOT_DELAY:-60}s after a successful
deployment instead, run with AUTO_REBOOT=yes, e.g.:
  AUTO_REBOOT=yes $0 [OPTIONS]
Cancel a pending auto-reboot with:
  systemctl stop shanios-auto-reboot.timer
EOF
}

main() {
    local ROLLBACK="no" CLEANUP="no" STORAGE_OPTIMIZE="no"
    local SET_CHANNEL="no" SET_CHANNEL_VAL=""
    local VERIFY_EXISTING="no" LIST_BACKUPS="no" CHANNEL_STATUS="no"
    local STATUS_ONLY="no" STATUS_CHECK="no" STATUS_JSON="no"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            -r|--rollback) ROLLBACK="yes"; shift ;;
            -c|--cleanup) CLEANUP="yes"; shift ;;
            -o|--optimize) STORAGE_OPTIMIZE="yes"; shift ;;
            --set-channel)
                [[ $# -ge 2 ]] || die "Missing argument for --set-channel (expected 'stable' or 'latest')"
                SET_CHANNEL="yes"
                SET_CHANNEL_VAL="$2"
                shift 2 ;;
            --verify-existing) VERIFY_EXISTING="yes"; shift ;;
            --list-backups) LIST_BACKUPS="yes"; shift ;;
            --channel-status) CHANNEL_STATUS="yes"; shift ;;
            --status) STATUS_ONLY="yes"; shift ;;
            --check) STATUS_CHECK="yes"; shift ;;
            --json) STATUS_JSON="yes"; shift ;;
            -t|--channel)
                [[ $# -ge 2 ]] || die "Missing argument for $1 (expected 'stable' or 'latest')"
                UPDATE_CHANNEL="$2"; shift 2 ;;
            -f|--force) FORCE_UPDATE="yes"; shift ;;
            --download-only) DOWNLOAD_ONLY="yes"; shift ;;
            -d|--dry-run) DRY_RUN="yes"; shift ;;
            -v|--verbose) VERBOSE="yes"; shift ;;
            --skip-self-update) SKIP_SELF_UPDATE="yes"; shift ;;
            --no-home-snapshot) HOME_SNAPSHOT="no"; shift ;;
            --profile)
                [[ $# -ge 2 ]] || die "Missing argument for --profile"
                if [[ ! "$2" =~ ^[a-z0-9_-]+$ ]]; then
                    die "Invalid profile name: $2 (use lowercase letters, digits, - or _)"
                fi
                PROFILE_OVERRIDE="$2"; shift 2 ;;
            --update-genefi) UPDATE_GENEFI="yes"; shift ;;
            --) shift; break ;;
            *) die "Invalid option: $1" ;;
        esac
    done

    # --profile: override the download profile for this run. The running
    # system's identity file is still required (see the startup check); it is
    # updated in finalize_update() only after a successful deploy, so a failed
    # or aborted deploy leaves the machine's identity untouched.
    if [[ -n "${PROFILE_OVERRIDE:-}" ]]; then
        log "Profile override: ${LOCAL_PROFILE} -> ${PROFILE_OVERRIDE}"
        LOCAL_PROFILE="$PROFILE_OVERRIDE"
    fi

    if [[ "$DOWNLOAD_ONLY" == "yes" ]]; then
        if [[ "$ROLLBACK" == "yes" || "$CLEANUP" == "yes" || "$STORAGE_OPTIMIZE" == "yes" || "$SET_CHANNEL" == "yes" || "$VERIFY_EXISTING" == "yes" || "$LIST_BACKUPS" == "yes" || "$CHANNEL_STATUS" == "yes" ]]; then
            die "--download-only cannot be combined with --rollback, --cleanup, --optimize, --set-channel, --verify-existing, --list-backups, or --channel-status"
        fi
    fi

    # read-only status: before check_root and the deploy lock on purpose
    if [[ "$STATUS_ONLY" == "yes" ]]; then
        [[ "$STATUS_JSON" == "yes" ]] || die "--status currently needs --json (human view: --channel-status / --verify-existing)"
        status_json "$STATUS_CHECK"
        exit 0
    fi
    # --json is a per-mode flag, not a global one: it belongs to --status and
    # now to --list-backups, and to nothing else. --check is NOT relaxed — it
    # is meaningless without --status (it asks the remote version pointers).
    # Bare --json or --check with neither mode still dies, exactly as before.
    if [[ "$STATUS_CHECK" == "yes" || "$STATUS_JSON" == "yes" ]]; then
        if [[ "$STATUS_CHECK" == "yes" && "$STATUS_ONLY" != "yes" ]]; then
            die "--check/--json go with --status"
        fi
        if [[ "$STATUS_JSON" == "yes" && "$STATUS_ONLY" != "yes" && "$LIST_BACKUPS" != "yes" ]]; then
            die "--check/--json go with --status (--json is also valid with --list-backups)"
        fi
    fi

    check_root
    acquire_deploy_lock
    [[ "${DRY_RUN}" == "yes" && -z "${SYSTEMD_INHIBITED:-}" ]] && log_warn "[DRY-RUN] Simulation mode active — no changes will be made to the system"

    if [[ "$SET_CHANNEL" == "yes" ]]; then
        set_channel_persistent "$SET_CHANNEL_VAL"
        exit 0
    fi

    if [[ "$VERIFY_EXISTING" == "yes" ]]; then
        verify_existing_deployment
        exit 0
    fi

    if [[ "$LIST_BACKUPS" == "yes" ]]; then
        if [[ "$STATUS_JSON" == "yes" ]]; then
            list_backups_json
        else
            list_backups
        fi
        exit 0
    fi

    if [[ "$CHANNEL_STATUS" == "yes" ]]; then
        channel_status
        exit 0
    fi

    check_tools
    set_update_channel "${UPDATE_CHANNEL:-}"
    set_environment
    [[ "$ROLLBACK" == "yes" ]] && { rollback_system; exit 0; }

    if [[ "$CLEANUP" == "yes" ]]; then
        trap - ERR
        set +e

        if is_mounted "$MOUNT_DIR"; then
            log_verbose "Cleaning up existing mount before cleanup"
            safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
        fi

        mkdir -p "$MOUNT_DIR"
        if mount -o subvolid=5 "$ROOT_DEV" "$MOUNT_DIR" 2>/dev/null; then
            cleanup_old_backups
            safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
        else
            log_verbose "Could not mount root filesystem for backup cleanup — skipping"
        fi
        cleanup_downloads

        log_success "Manual cleanup complete"
        exit 0
    fi

    if [[ "$STORAGE_OPTIMIZE" == "yes" ]]; then
        optimize_storage
        exit 0
    fi

    check_internet
    self_update
    persist_state
    inhibit_system
    validate_boot
    fetch_update

    if [[ -f "${STATE_DIR}/skip-deployment" ]]; then
        log "System is up to date — skipping deployment, running post-update maintenance"

        trap - ERR
        set +e

        # Ensure clean mount state
        if is_mounted "$MOUNT_DIR"; then
            log_verbose "Cleaning up existing mount before maintenance"
            safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
        fi

        mkdir -p "$MOUNT_DIR"
        if mount -o subvolid=5 "$ROOT_DEV" "$MOUNT_DIR" 2>/dev/null; then
            if btrfs_subvol_exists "$MOUNT_DIR/@blue" && btrfs_subvol_exists "$MOUNT_DIR/@green"; then
                cleanup_old_backups || log_verbose "Backup cleanup warnings"
            fi
            safe_umount "$MOUNT_DIR" || force_umount_all "$MOUNT_DIR" || true
        else
            log_verbose "Could not mount root filesystem for maintenance — skipping backup cleanup"
        fi

        cleanup_downloads || log_verbose "Download cleanup warnings"

        log_success "Maintenance complete"
        log "Tip: run with --optimize to reclaim disk space via deduplication"
        exit 0
    fi

    # Only once there is something to download: checked first, a full disk
    # made every "no update" run die too (a minimum-size install failed its
    # daily update check with nothing to update - shani-testbed, 2026-09-24).
    check_space
    download_update || die "Download failed"

    if [[ "$DOWNLOAD_ONLY" == "yes" ]]; then
        log_success "Download-only mode: image v${REMOTE_VERSION} fetched and verified — skipping deployment"
        log "Run without --download-only to deploy the cached image"
        exit 0
    fi

    deploy_update || die "Deployment failed"
    if [[ "${DRY_RUN}" == "yes" ]]; then
        log_success "[DRY-RUN] Simulation complete — nothing was changed"
    elif [[ -f "$DEPLOY_PENDING" ]]; then
        finalize_update
    else
        log_warn "Deployment pipeline completed but no pending flag was found — state may be inconsistent"
    fi
}

main "$@"
