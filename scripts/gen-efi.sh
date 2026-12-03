#!/bin/bash
# gen-efi.sh – Generate and update the Unified Kernel Image (UKI) for Secure Boot.
#
# Usage:
#   ./gen-efi.sh configure <target_slot>  — generate/update UKI for a slot
#   ./gen-efi.sh enroll-mok               — stage MOK enrollment without rebuilding UKI
#   ./gen-efi.sh enroll-tpm2              — enroll TPM2 for automatic LUKS unlock
#   ./gen-efi.sh enroll-tpm2 --stdin [--with-pin]
#                                         — same without prompts (GUIs: Shani Cassini):
#                                           line 1 = LUKS passphrase, line 2 = TPM2 PIN
#   ./gen-efi.sh tpm2-status --json       — encryption / TPM2 / Secure Boot state
#   ./gen-efi.sh cleanup-mok             — remove old MOK keys after new key is confirmed
#   ./gen-efi.sh cleanup-tpm2            — remove stale TPM2 LUKS slots after re-enrolment
#   ./gen-efi.sh remove-tpm2             — fully disable TPM2 auto-unlock (all slots)
#
# ENHANCED:
# - Validates target slot against booted slot
# - Auto-mounts/unmounts ESP
# - Safe for direct calls (only for current slot)
# - Safe for chroot calls (from shani-deploy)
#
# Must be run as root.

set -Eeuo pipefail

# Check for required dependencies.
#
# The read-only subcommands get the reduced set. The `*)` list is load-bearing,
# not verbose: every other subcommand signs or writes boot state, and relaxing
# it is how a machine stops booting. Keep it.
# systemd-cryptenroll and mokutil are absent from the read-only set on purpose --
# tpm2_status_json() already treats them as optional and reports their absence
# as a false field, so requiring them would reintroduce the failure being fixed.
case "${1:-}" in
    tpm2-status|pcrlock-status)
        REQUIRED_CMDS=("cryptsetup" "jq" "grep" "awk" "sed" "date")
        ;;
    # Key management on the LUKS volume only: no UKI, signing or boot state.
    recovery-key|luks-header-backup)
        REQUIRED_CMDS=("cryptsetup" "grep" "sed" "date" "mktemp" "cat")
        ;;
    *)
        REQUIRED_CMDS=("blkid" "dracut" "sbsign" "sbverify" "bootctl" "ls" "grep" "sort" "tail" "awk" "mkdir" "cat" "cryptsetup" "stat" "btrfs" "lsblk" "findmnt" "df")
        ;;
esac
for cmd in "${REQUIRED_CMDS[@]}"; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI][ERROR] Required command '$cmd' not found. Please install it." >&2
        exit 1
    fi
done

if [[ $EUID -ne 0 ]]; then
    self=$(readlink -f "$0")
    if command -v pkexec &>/dev/null; then
        exec pkexec "$self" "$@"
    elif command -v sudo &>/dev/null; then
        exec sudo "$self" "$@"
    else
        echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI][ERROR] Must run as root." >&2
        exit 1
    fi
fi

if [[ "${1:-}" != "configure" && "${1:-}" != "enroll-mok" && "${1:-}" != "enroll-tpm2" && "${1:-}" != "cleanup-mok" && "${1:-}" != "cleanup-tpm2" && "${1:-}" != "remove-tpm2" && "${1:-}" != "tpm2-status" && "${1:-}" != "pcrlock-status" && "${1:-}" != "recovery-key" && "${1:-}" != "luks-header-backup" ]]; then
    echo "Usage:"
    echo "  $0 configure <target_slot>    — generate UKI for blue or green slot"
    echo "  $0 enroll-mok                — stage MOK enrollment (re-signs EFI binaries, no UKI rebuild)"
    echo "  $0 enroll-tpm2               — enroll TPM2 for automatic LUKS unlock"
    echo "  $0 enroll-tpm2 --stdin [--with-pin]  — same, no prompts: passphrase (then PIN) on stdin"
    echo "  $0 recovery-key --stdin      — a new recovery key (older recovery keys stop working); passphrase on stdin"
    echo "  $0 luks-header-backup        — a copy of the LUKS header, written to stdout"
    echo "  $0 tpm2-status --json        — encryption / TPM2 / Secure Boot state as JSON"
    echo "  $0 pcrlock-status --json     — which PCR policy the volume is locked against (pcrlock or literal)"
    echo "  $0 cleanup-mok               — delete old MOK keys after new key is confirmed enrolled"
    echo "  $0 cleanup-tpm2              — remove stale TPM2 LUKS slots after re-enrolment"
    echo "  $0 remove-tpm2               — fully disable TPM2 auto-unlock (wipes all TPM2 slots)"
    exit 1
fi

# TARGET_SLOT only required for configure
if [[ "${1:-}" == "configure" ]]; then
    if [[ -z "${2:-}" ]]; then
        echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI][ERROR] Missing target slot. Usage: $0 configure <target_slot>" >&2
        exit 1
    fi
    TARGET_SLOT="$2"
    if [[ ! "$TARGET_SLOT" =~ ^(blue|green)$ ]]; then
        echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI][ERROR] Invalid target slot '$TARGET_SLOT' — must be 'blue' or 'green'." >&2
        exit 1
    fi
    CMDLINE_FILE="/etc/kernel/install_cmdline_${TARGET_SLOT}"
else
    TARGET_SLOT=""
    CMDLINE_FILE=""
fi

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

DEFAULT_deploy_esp_path="/boot/efi"
DEFAULT_deploy_rootlabel="shani_root"

# Check the two config values that this script turns into a mount target, a
# device path or a write destination. The parser itself accepts any value --
# printf -v '%s' does not expand it, so there is no injection, but nothing
# downstream checks it either: deploy_esp_path reaches `mount "$ESP"`,
# `umount "$ESP"`, `mkdir -p "$ESP/EFI/BOOT"` and a `cp` onto the ESP, and
# deploy_rootlabel is interpolated into /dev/mapper/<label> and handed to
# cryptsetup. A mistyped or hand-edited shani.conf should not be able to point
# any of those somewhere unintended.
#
# A rejected value falls back to the default and says so on stderr, rather than
# being used or silently ignored. This deliberately does NOT gate on a key
# allowlist: the shipped sample config documents 34 keys while the scripts read
# 38, so an allowlist built from the sample would silently drop 12 keys that are
# live today (deploy_booted, deploy_state, deploy_auto_rollback_done,
# deploy_genefi_bin, ...). The sample is documentation, not an inventory.
#
# Note this is a robustness fix, not a privilege boundary. The user-override
# path resolves to /.config/shani/shani.conf when HOME is unset, which is the
# case under pkexec and under a system service, so a user's ~/.config copy is
# not read by the privileged paths that matter. Only a root-written
# /etc/shani/shani.conf can produce a bad value here.
_validate_config() {
    local bad=""
    if [[ -n "${deploy_esp_path:-}" ]]; then
        if [[ "$deploy_esp_path" != /* ]]; then
            bad="esp_path='${deploy_esp_path}' is not an absolute path"
        elif [[ "$deploy_esp_path" == "/" ]]; then
            bad="esp_path=/ is not a usable ESP mountpoint"
        elif [[ "$deploy_esp_path" == *..* ]]; then
            bad="esp_path='${deploy_esp_path}' contains '..'"
        fi
        if [[ -n "$bad" ]]; then
            echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI][WARN] shani.conf: ${bad}; using ${DEFAULT_deploy_esp_path}" >&2
            deploy_esp_path="$DEFAULT_deploy_esp_path"
        fi
    fi
    if [[ -n "${deploy_rootlabel:-}" && ! "$deploy_rootlabel" =~ ^[A-Za-z0-9_-]+$ ]]; then
        echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI][WARN] shani.conf: rootlabel='${deploy_rootlabel}' is not a plain device-mapper name; using ${DEFAULT_deploy_rootlabel}" >&2
        deploy_rootlabel="$DEFAULT_deploy_rootlabel"
    fi
}

if [[ -f /etc/shani/shani.conf ]]; then
    _load_ini_config /etc/shani/shani.conf
fi
if [[ -f "${XDG_CONFIG_HOME:-${HOME:-}/.config}/shani/shani.conf" ]]; then
    _load_ini_config "${XDG_CONFIG_HOME:-${HOME:-}/.config}/shani/shani.conf"
fi
_validate_config

readonly OS_NAME="shanios"
# ESP and EFI_DIR are intentionally NOT readonly: ensure_esp_mounted() may
# repoint them to /boot/efi or /efi (or a discovered PARTLABEL=EFI partition)
# when the configured deploy_esp_path is not mounted. error_exit/cleanup_esp
# unmount whatever ESP currently points at, so the repointed value is honored.
ESP="${deploy_esp_path:-${DEFAULT_deploy_esp_path}}"
EFI_DIR="$ESP/EFI/${OS_NAME}"
readonly MOK_KEY="/etc/secureboot/keys/MOK.key"
readonly MOK_CRT="/etc/secureboot/keys/MOK.crt"
readonly ROOTLABEL="${deploy_rootlabel:-${DEFAULT_deploy_rootlabel}}"

# Ensure MOK keys exist — they are normally placed by build-base-image.sh and
# verified by configure.sh at install time. If missing (e.g. custom image built
# without keys), generate a fresh set and set MOK_KEYS_GENERATED=1 so
# reenroll_mok_keys can re-sign existing EFI binaries and stage enrollment.
MOK_KEYS_GENERATED=0

ensure_mok_keys() {
    if [[ -f "$MOK_KEY" && -f "$MOK_CRT" ]]; then
        # Validate that MOK.key and MOK.crt are a matching keypair.
        # A mismatch (e.g. cert replaced without replacing the key, or vice versa)
        # causes sbsign to fail deep inside dracut with an opaque OpenSSL error:
        #   "key values mismatch" / "private key does not match certificate"
        # Detect it here and regenerate so the error is caught early and clearly.
        # || true on both: this whole block exists to detect a corrupt/
        # unparseable MOK_KEY or MOK_CRT -- exactly when openssl itself fails
        # and pipefail would otherwise abort the bare assignment before the
        # mismatch check below ever runs.
        local key_pub cert_pub
        key_pub=$(openssl rsa  -in "$MOK_KEY" -pubout 2>/dev/null | openssl md5 2>/dev/null | awk '{print $2}') || true
        cert_pub=$(openssl x509 -in "$MOK_CRT" -pubkey -noout 2>/dev/null | openssl md5 2>/dev/null | awk '{print $2}') || true
        if [[ -z "$key_pub" || -z "$cert_pub" || "$key_pub" != "$cert_pub" ]]; then
            # Regenerating here is correct - sbsign cannot use a mismatched
            # pair - but it is NOT a local repair. It replaces the key every
            # existing UKI was signed with, so the next boot needs the user to
            # accept a MokManager prompt for a key they never asked to rotate,
            # and if that prompt is missed Secure Boot refuses the new UKI
            # while the old one has already been overwritten (generate_uki
            # `mv`s the new UKI over the live one). So the rotation is called
            # out as ACTION REQUIRED, the same way enrollment is, rather than
            # logged as a warning that reads like a tidied-up detail.
            log_warn "MOK.key and MOK.crt do not match (key=$key_pub cert=$cert_pub) — regenerating keypair"
            log_warn "ACTION REQUIRED: this ROTATES the Secure Boot signing key."
            log_warn "  Every UKI signed with the old key stops booting, and the"
            log_warn "  firmware must enrol the new one at the next reboot."
            log_warn "  Confirm the MokManager prompt, or run 'gen-efi cleanup-mok'"
            log_warn "  afterwards to remove the superseded key."
            rm -f "$MOK_KEY" "$MOK_CRT" /etc/secureboot/keys/MOK.der
            # Fall through to the generation path below.
        else
            log "MOK keys present and keypair validated"
            # Validate MOK.der — regenerate from MOK.crt if missing or corrupt.
            # mokutil requires valid DER; a corrupt file produces:
            #   "Abort!!! ... is not a valid x509 certificate in DER format"
            local mok_der_path="/etc/secureboot/keys/MOK.der"
            local der_valid=0
            if [[ -f "$mok_der_path" ]]; then
                openssl x509 -in "$mok_der_path" -inform DER -noout &>/dev/null && der_valid=1
            fi
            if (( ! der_valid )); then
                log_warn "MOK.der missing or invalid — regenerating from MOK.crt"
                openssl x509 -in "$MOK_CRT" -outform DER \
                    -out "$mok_der_path" \
                    || error_exit "Failed to regenerate MOK.der from MOK.crt"
                log "MOK.der regenerated"
            fi
            return 0
        fi
    fi

    # MOK.der is the public cert only — the private key is never stored in the
    # EFI partition, so we cannot recover signing capability from MOK.der alone.
    if [[ -f /etc/secureboot/keys/MOK.der ]]; then
        log_warn "MOK.key or MOK.crt missing but MOK.der exists — keypair is partially corrupted"
        log_warn "The private key cannot be recovered from MOK.der"
    fi

    log_warn "Generating new MOK keypair"
    log_warn "ACTION REQUIRED: this is a NEW Secure Boot signing key. The next"
    log_warn "  reboot must be confirmed at the MokManager prompt, or Secure Boot"
    log_warn "  will refuse UKIs signed with it."
    mkdir -p /etc/secureboot/keys
    openssl req -newkey rsa:2048 -nodes \
        -keyout "$MOK_KEY" \
        -new -x509 -sha256 -days 3650 \
        -out "$MOK_CRT" \
        -subj "/CN=Shani OS Secure Boot Key/" \
        || error_exit "MOK key generation failed"

    openssl x509 -in "$MOK_CRT" -outform DER \
        -out /etc/secureboot/keys/MOK.der \
        || error_exit "MOK DER export failed"

    chmod 0600 "$MOK_KEY"
    MOK_KEYS_GENERATED=1
    log "MOK keys generated"
}

# Re-sign all existing EFI binaries with the newly generated keys and stage
# MOK enrollment. Called only when MOK_KEYS_GENERATED=1, after ESP is mounted.
reenroll_mok_keys() {
    log "Re-signing existing EFI binaries with new MOK keys"
    # Force-restore + re-sign bootloader binaries (grubx64.efi, shim)
    # then stage MOK enrollment via the shared helpers.
    update_bootloader force
    _stage_mok_enrollment || log_warn "MOK enrollment staging encountered an issue — EFI binaries were re-signed successfully"
}

_mokutil_hash_enroll() {
    local der_file="$1"
    local tmp_hash tmp_err
    tmp_hash=$(mktemp)
    tmp_err=$(mktemp)

    # MOK_ROOT_PW=1: use the root password from /etc/shadow, the same choice
    # the installer's Secure Boot page offers (`mokutil --root-pw`).
    if [[ "${MOK_ROOT_PW:-0}" == "1" ]]; then
        if mokutil --import "$der_file" --root-pw >"$tmp_err" 2>&1; then
            log "MOK enrollment staged — confirm with the root password in MokManager on first boot"
            rm -f "$tmp_hash" "$tmp_err"
            return 0
        fi
        log_warn "mokutil --import --root-pw failed: $(cat "$tmp_err" 2>/dev/null)"
        rm -f "$tmp_hash" "$tmp_err"
        return 1
    fi

    local mok_password="${MOK_PASSWORD:-shanios}"
    local hash_ok=0 import_ok=0
    if mokutil --generate-hash="$mok_password" > "$tmp_hash" 2>"$tmp_err"; then
        hash_ok=1
    else
        log_warn "mokutil --generate-hash failed: $(cat "$tmp_err" 2>/dev/null)"
    fi

    if (( hash_ok )); then
        if mokutil --import "$der_file" --hash-file "$tmp_hash" >"$tmp_err" 2>&1; then
            import_ok=1
            log "MOK enrollment staged — confirm with password '${mok_password}' in MokManager on first boot"
        else
            log_warn "mokutil --import failed: $(cat "$tmp_err" 2>/dev/null)"
        fi
    fi

    if (( ! import_ok )); then
        log_warn "mokutil enrollment staging failed — MOK.der copied to ESP for manual enrollment"
        log_warn "Manual steps: reboot → select 'Enroll MOK' → 'Enroll key from disk' → EFI/BOOT/MOK.der"
    fi

    rm -f "$tmp_hash" "$tmp_err"
}

# Track if we mounted ESP
ESP_WAS_UNMOUNTED=0

log() {
    echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI] $*"
}

log_warn() {
    echo "$(date "+%Y-%m-%d %H:%M:%S") [GENEFI][WARN] $*"
}

error_exit() {
    log "ERROR: $*"
    # Only unmount ESP if we were the ones who mounted it
    if [[ ${ESP_WAS_UNMOUNTED:-0} -eq 1 ]]; then
        umount "$ESP" 2>/dev/null || true
        ESP_WAS_UNMOUNTED=0
    fi
    exit 1
}

# Detect if we're in chroot
in_chroot() {
    local root_id proc_id
    root_id=$(stat -c %d:%i / 2>/dev/null) || return 1
    # Fail CLOSED, not open: a failed stat here must never be silently
    # treated as "yes we're in a chroot" -- that would make
    # validate_target_slot() skip its check against writing the wrong
    # slot's boot entry on the live system. If we cannot determine chroot
    # status at all, error out instead of guessing.
    proc_id=$(stat -c %d:%i /proc/1/root/. 2>/dev/null) || \
        error_exit "Cannot determine chroot status: 'stat /proc/1/root' failed. Refusing to guess whether this is a chroot — this check exists to prevent writing a boot entry for the wrong slot."
    [[ "$root_id" != "$proc_id" ]]
}

# Get currently booted slot — unified implementation matching shani-deploy/shani-update.
get_booted_subvol() {
    # Keep this parsing logic in sync with the other 3 copies —
    # shani-update.sh's _get_booted_subvol(), shani-deploy.sh's
    # get_booted_subvol(), shani-health.sh's _get_booted_subvol() — see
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
        error_exit "Cannot detect booted subvolume — /proc/cmdline has no subvol= and btrfs get-default returned nothing."
    fi
    echo "$subvol"
}

# Validate target slot
validate_target_slot() {
    local target="$1"

    # If in chroot, trust shani-deploy
    if in_chroot; then
        log "Running in chroot, proceeding..."
        return 0
    fi

    # Get booted slot
    local booted
    booted=$(get_booted_subvol)
    log "Booted slot: @${booted}"
    log "Target slot: @${target}"

    # Check if target matches booted
    if [[ "$target" != "$booted" ]]; then
        echo "" >&2
        log "ERROR: Cannot generate UKI for inactive slot from live system!"
        log "ERROR: You are booted in: @${booted}"
        log "ERROR: You are trying to generate for: @${target}"
        echo "" >&2
        log "ERROR: This would use @${booted}'s kernel for @${target}'s boot entry!"
        echo "" >&2
        log "ERROR: Solutions:"
        log "ERROR:   1. Run: gen-efi configure ${booted}  (regenerate current booted slot)"
        log "ERROR:   2. Use: shani-deploy  (handles @${target} via chroot on next deploy)"
        log "ERROR:      Or:  shani-deploy --rollback  (restores @${target} and regenerates its UKI)"
        echo "" >&2
        return 1
    fi

    log "Target matches booted slot, safe to proceed ✓"
    return 0
}

# Ensure ESP is mounted.
#
# Fallback chain:
#   a. Configured ESP path already a mountpoint → use it.
#   b. `mount "$ESP"` succeeds → use it (ESP_WAS_UNMOUNTED=1).
#   c. /etc/fstab has /boot/efi or /efi entry → mount it, repoint ESP/EFI_DIR.
#   d. `mount LABEL=shani_boot /boot/efi` — this codebase's own ESP labeling
#      convention (see shani-deploy.sh), repoint ESP/EFI_DIR. The most
#      reliable fallback in practice — verified live to work in a real
#      systemd-nspawn test container where (e) below does not.
#   e. Best-effort last resort: discover a PARTLABEL=EFI or C12A7328-type
#      vfat partition via lsblk, mount it at /boot/efi, repoint ESP/EFI_DIR.
#      Confirmed live NOT to work inside a chroot/container whose mount
#      namespace only exposes the ESP partition node, not its parent
#      whole-disk device — lsblk needs the parent to read PARTLABEL/PARTTYPE
#      from the GPT header, so this step silently no-ops there. Kept as a
#      fallback for environments where the parent device IS visible and the
#      label isn't "shani_boot" (e.g. a differently-provisioned disk).
#   f. All fail → error_exit.
#
# When this function repoints ESP/EFI_DIR, error_exit/cleanup_esp will
# `umount "$ESP"` against the repointed value — which is exactly the mount
# this function created. No separate tracking of the mountpoint is needed.
ensure_esp_mounted() {
    # (a) Already mounted at the configured ESP path.
    if mountpoint -q "$ESP" 2>/dev/null; then
        return 0
    fi

    # (b) Try mounting the configured ESP path directly.
    log "ESP not mounted at ${ESP}, mounting temporarily..."
    if mount "$ESP" 2>/dev/null; then
        ESP_WAS_UNMOUNTED=1
        return 0
    fi

    # (c) Fall back to /etc/fstab entries for /boot/efi or /efi.
    if [[ -r /etc/fstab ]]; then
        if grep -qE '[[:space:]]/boot/efi[[:space:]]' /etc/fstab; then
            mkdir -p /boot/efi
            if mount /boot/efi 2>/dev/null; then
                ESP="/boot/efi"
                EFI_DIR="$ESP/EFI/${OS_NAME}"
                ESP_WAS_UNMOUNTED=1
                log "ESP repointed to /boot/efi (fstab entry)"
                return 0
            fi
        fi
        if grep -qE '[[:space:]]/efi[[:space:]]' /etc/fstab; then
            mkdir -p /efi
            if mount /efi 2>/dev/null; then
                ESP="/efi"
                EFI_DIR="$ESP/EFI/${OS_NAME}"
                ESP_WAS_UNMOUNTED=1
                log "ESP repointed to /efi (fstab entry)"
                return 0
            fi
        fi
    fi

    # (d) Mount by this project's well-known ESP filesystem label — the same
    # convention shani-deploy.sh already uses in 3 places ("mount LABEL=shani_boot
    # ..."). This resolves via /dev/disk/by-label/, which udev populates from the
    # filesystem superblock alone. Try this before the lsblk-based discovery below:
    # confirmed live in a real systemd-nspawn test container that lsblk's
    # PARTLABEL/PARTTYPE columns come back empty for the ESP partition node there
    # (the parent whole-disk device isn't bind-mounted into the container, and
    # lsblk needs it to read the GPT partition table), while LABEL=shani_boot
    # mounts correctly in the same environment.
    mkdir -p /boot/efi
    if mount LABEL=shani_boot /boot/efi 2>/dev/null; then
        ESP="/boot/efi"
        EFI_DIR="$ESP/EFI/${OS_NAME}"
        ESP_WAS_UNMOUNTED=1
        log "ESP repointed to /boot/efi (LABEL=shani_boot)"
        return 0
    fi

    # (e) Last resort: discover an EFI System Partition by PARTLABEL or partition
    # type GUID. Best-effort only — known not to work when the parent whole-disk
    # device node isn't visible (chroot/container contexts); (d) above is the more
    # reliable fallback for this codebase's actual ESP labeling convention.
    local esp_dev=""
    esp_dev="$(lsblk -no PATH,PARTLABEL,FSTYPE 2>/dev/null | awk '$2=="EFI" && $3 ~ /vfat|fat/ {print $1; exit}')"
    if [[ -z "$esp_dev" ]]; then
        esp_dev="$(lsblk -no PATH,FSTYPE,PARTTYPE 2>/dev/null | awk '$3 ~ /[Cc]12[Aa]7328|[Ee][Ff][Ii]/ && $2 ~ /vfat|fat/ {print $1; exit}')"
    fi
    if [[ -n "$esp_dev" && -b "$esp_dev" ]]; then
        mkdir -p /boot/efi
        if mount -t vfat "$esp_dev" /boot/efi 2>/dev/null; then
            ESP="/boot/efi"
            EFI_DIR="$ESP/EFI/${OS_NAME}"
            ESP_WAS_UNMOUNTED=1
            log "ESP repointed to /boot/efi (discovered partition: ${esp_dev})"
            return 0
        fi
    fi

    # (f) All fallbacks exhausted.
    error_exit "Could not mount an EFI partition. Fix /etc/fstab or mount the ESP manually, then re-run."
}

# Unmount ESP if we mounted it
cleanup_esp() {
    if [[ $ESP_WAS_UNMOUNTED -eq 1 ]]; then
        log "Unmounting ESP..."
        umount "$ESP" 2>/dev/null || log "WARNING: Could not unmount ESP"
        ESP_WAS_UNMOUNTED=0
    fi
}

sign_efi_binary() {
    local file="$1"

    # Check if the binary is already validly signed with the current MOK.crt.
    # If so, skip signing — no need to re-sign or strip anything.
    if sbverify --cert "$MOK_CRT" "$file" &>/dev/null 2>&1; then
        log "$(basename "$file") already signed with current key — skipping"
        return 0
    fi

    # Pre-flight: verify MOK.key and MOK.crt are a matching keypair before
    # invoking sbsign. A mismatch produces an opaque OpenSSL error deep inside
    # sbsign/dracut; catching it here gives an actionable message.
    # || true on both: same reasoning as ensure_mok_keys() -- a corrupt/
    # unparseable key or cert must reach the error_exit below, not crash
    # this bare assignment via pipefail first.
    local _kp _cp
    _kp=$(openssl rsa  -in "$MOK_KEY" -pubout 2>/dev/null | openssl md5 2>/dev/null | awk '{print $2}') || true
    _cp=$(openssl x509 -in "$MOK_CRT" -pubkey -noout 2>/dev/null | openssl md5 2>/dev/null | awk '{print $2}') || true
    if [[ -z "$_kp" || -z "$_cp" || "$_kp" != "$_cp" ]]; then
        error_exit "MOK.key and MOK.crt do not match — run: rm ${MOK_KEY} ${MOK_CRT} /etc/secureboot/keys/MOK.der && gen-efi configure <slot>"
    fi

    # Not signed with our key — sign it now.
    # Use fixed .tmp names (not mktemp) so the EXIT trap and any manual cleanup
    # can find and remove them reliably. Only one root process runs at a time.
    local tmp_signed="${file}.signed.tmp"
    local tmp_backup="${file}.orig.tmp"
    rm -f "$tmp_signed" "$tmp_backup"
    cp "$file" "$tmp_backup" || { rm -f "$tmp_signed" "$tmp_backup"; error_exit "Failed to backup ${file} before signing"; }
    if ! sbsign --key "$MOK_KEY" --cert "$MOK_CRT" --output "$tmp_signed" "$file"; then
        rm -f "$tmp_signed" "$tmp_backup"
        error_exit "sbsign failed for $file"
    fi
    # Verify the freshly-signed TMP file BEFORE it ever replaces the live
    # binary — the live file must never be observed in a signed-but-invalid
    # state. Only a tmp file that verifies clean is moved into place.
    if ! sbverify --cert "$MOK_CRT" "$tmp_signed" &>/dev/null 2>&1; then
        log_warn "sbverify failed for freshly-signed ${tmp_signed} — leaving ${file} untouched"
        rm -f "$tmp_signed" "$tmp_backup"
        error_exit "sbverify failed for signed output of $file — live file left unchanged"
    fi
    mv "$tmp_signed" "$file" || { rm -f "$tmp_signed" "$tmp_backup"; error_exit "Failed to move verified signed file into place for $file"; }
    rm -f "$tmp_backup"
}

get_kernel_version() {
    local kernel_ver
    # || true: pipefail means grep finding nothing (empty/missing modules dir)
    # makes this whole bare assignment abort under set -e -- bypassing the
    # error_exit right below that exists specifically to handle that case.
    kernel_ver=$(find /usr/lib/modules/ -maxdepth 1 -mindepth 1 -type d \
        2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[^/]*$' | sort -V | tail -n 1) || true
    if [[ -z "$kernel_ver" ]]; then
        error_exit "No valid kernel version found in /usr/lib/modules/"
    fi
    echo "$kernel_ver"
}

generate_cmdline() {
    local slot="$1"
    # Accept pre-detected LUKS UUID to stay consistent with ensure_crypttab.
    local provided_luks_uuid="${2:-}"
    # Always regenerate — never reuse a cached file. The generation is fast
    # (one blkid call) and a stale file (e.g. after LUKS UUID change, swap
    # recreate, or keymap change) would silently produce a broken UKI.
    if [[ -f "$CMDLINE_FILE" ]]; then
        log "Regenerating cmdline for ${slot} (replacing existing ${CMDLINE_FILE})"
    fi

    local fs_uuid
    fs_uuid=$(blkid -s UUID -o value /dev/disk/by-label/"${ROOTLABEL}" 2>/dev/null || true)
    if [[ -z "$fs_uuid" ]]; then
        # Fallback 1: findmnt on the root mount (works in chroot/live where
        # the root device is already mounted and blkid by-label may not resolve).
        fs_uuid=$(findmnt -no UUID / 2>/dev/null || true)
    fi
    if [[ -z "$fs_uuid" ]]; then
        # Fallback 2: parse /etc/fstab for the root entry's UUID=.
        fs_uuid=$(awk '$2=="/" && $1 ~ /^UUID=/ {sub(/^UUID=/,"",$1); print $1; exit}' /etc/fstab 2>/dev/null || true)
    fi
    if [[ -z "$fs_uuid" ]]; then
        if [[ -f "$CMDLINE_FILE" ]]; then
            log_warn "Failed to retrieve filesystem UUID for label ${ROOTLABEL} — keeping existing cmdline file unchanged"
            return 2
        fi
        error_exit "Failed to retrieve filesystem UUID for label ${ROOTLABEL} and no existing cmdline to fall back to"
    fi

    local rootdev encryption_params resume_uuid

    if [[ -e "/dev/mapper/${ROOTLABEL}" ]]; then
        local luks_uuid
        if [[ -n "$provided_luks_uuid" ]]; then
            # UUID already detected upstream — no need to re-detect underlying device.
            luks_uuid="$provided_luks_uuid"
        else
            local underlying
            underlying=$(cryptsetup status /dev/mapper/"${ROOTLABEL}" 2>/dev/null | sed -n 's/^ *device: *//p' | tr -d '
' | xargs | awk '{print $NF}') || true
            if [[ -z "$underlying" ]]; then
                if [[ -f "$CMDLINE_FILE" ]]; then
                    log_warn "Could not determine underlying block device for /dev/mapper/${ROOTLABEL} — keeping existing cmdline file unchanged"
                    return 2
                fi
                error_exit "Could not determine underlying block device for /dev/mapper/${ROOTLABEL} and no existing cmdline to fall back to"
            fi
            luks_uuid=$(cryptsetup luksUUID "$underlying" 2>/dev/null || true)
            if [[ -z "$luks_uuid" ]]; then
                if [[ -f "$CMDLINE_FILE" ]]; then
                    log_warn "Failed to retrieve LUKS UUID from ${underlying} — keeping existing cmdline file unchanged"
                    return 2
                fi
                error_exit "Failed to retrieve LUKS UUID from underlying device ${underlying} and no existing cmdline to fall back to"
            fi
        fi
        rootdev="/dev/mapper/${ROOTLABEL}"
        encryption_params=" rd.luks.uuid=${luks_uuid} rd.luks.name=${luks_uuid}=${ROOTLABEL} rd.luks.options=${luks_uuid}=tpm2-device=auto"
        resume_uuid="${luks_uuid}"
    else
        rootdev="UUID=${fs_uuid}"
        encryption_params=""
        resume_uuid="${fs_uuid}"
    fi

    local cmdline="quiet splash loglevel=3 rd.udev.log_level=3 udev.log_level=3 rd.systemd.show_status=false systemd.show_status=false vt.global_cursor_default=0 systemd.volatile=state ro lsm=landlock,lockdown,yama,integrity,apparmor,bpf lockdown=confidentiality panic=10 rootfstype=btrfs rootflags=subvol=@${slot},ro,noatime,compress=zstd,space_cache=v2,autodefrag${encryption_params} root=${rootdev}"

    if [[ -f /etc/vconsole.conf ]]; then
        local keymap
        keymap=$(grep -E '^KEYMAP=' /etc/vconsole.conf 2>/dev/null | cut -d= -f2 || true)
        # Sanitize: keyboard layout names are alphanumeric with hyphens, dots, underscores only
        keymap=$(printf '%s' "$keymap" | tr -cd 'A-Za-z0-9._-')
        if [[ -n "$keymap" && ${#keymap} -le 64 ]]; then
            cmdline+=" rd.vconsole.keymap=$keymap"
        fi
    fi

    if [[ -f /swap/swapfile ]]; then
        local swap_offset btrfs_out

        # Get raw output (supports both old and new btrfs-progs)
        btrfs_out=$(btrfs inspect-internal map-swapfile -r /swap/swapfile 2>/dev/null || echo "")

        # Try parsing "resume_offset: <num>" first, fallback to last numeric field
        swap_offset=$(
            echo "$btrfs_out" \
            | awk -F'[: \t]+' '/resume_offset/ {print $2; found=1} END {if (!found) exit 1}' 2>/dev/null \
            || echo "$btrfs_out" | awk 'NF {last=$NF} END {print last+0}' 2>/dev/null \
            || echo ""
        )

        if [[ -n "$swap_offset" && "$swap_offset" != "0" ]]; then
            cmdline+=" resume=UUID=${resume_uuid} resume_offset=${swap_offset}"
        else
            log "WARNING: Swap file exists but failed to determine valid swap offset."
        fi
    fi

    # Write atomically: write to a fixed-name .tmp sibling then rename into
    # place. Using a fixed name (not mktemp) is fine — only one root process
    # runs this at a time and it avoids leaving random tmp files on failure.
    # The rename(2) is atomic on the same filesystem so the live file is never
    # partially overwritten.
    local tmp_cmdline="${CMDLINE_FILE}.tmp"
    mkdir -p "$(dirname "$CMDLINE_FILE")" || {
        if [[ -f "$CMDLINE_FILE" ]]; then
            log_warn "Could not create cmdline directory — keeping existing cmdline file unchanged"
            return 2
        fi
        error_exit "Could not create cmdline directory and no existing cmdline to fall back to"
    }
    printf '%s\n' "$cmdline" > "$tmp_cmdline" || {
        rm -f "$tmp_cmdline"
        if [[ -f "$CMDLINE_FILE" ]]; then
            log_warn "Failed to write cmdline — keeping existing cmdline file unchanged"
            return 2
        fi
        error_exit "Failed to write cmdline and no existing cmdline to fall back to"
    }
    chmod 0644 "$tmp_cmdline"
    if ! mv "$tmp_cmdline" "$CMDLINE_FILE"; then
        rm -f "$tmp_cmdline"
        if [[ -f "$CMDLINE_FILE" ]]; then
            log_warn "Failed to rename cmdline into place — keeping existing cmdline file unchanged"
            return 2
        fi
        error_exit "Failed to rename cmdline and no existing cmdline to fall back to"
    fi
    log "Kernel cmdline generated for ${slot} (saved in ${CMDLINE_FILE})"
}

ensure_crypttab() {
    # Passphrase-only system — no keyfile, no ESP key recovery.
    # Credential field in crypttab is always 'none'; passphrase is the LUKS
    # fallback at all times. TPM2 auto-unlock is an additive post-install
    # enrollment via 'gen-efi enroll-tpm2' and requires no entry here.
    #
    # UUID resolution priority:
    #   1. provided_uuid  — passed from generate_uki() to avoid duplicate calls
    #   2. cryptsetup status + luksUUID — live device, most authoritative
    #   3. existing /etc/crypttab UUID — last resort for chroot environments
    #      where the device path returned by cryptsetup status is inaccessible
    #      to luksUUID inside the chroot (path exists on host, not in chroot ns)
    local provided_uuid="${1:-}"
    local luks_uuid=""
    local _crypttab_trusted=0

    if [[ -n "$provided_uuid" ]]; then
        luks_uuid="$provided_uuid"
    else
        local underlying
        underlying=$(cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null \
            | sed -n 's/^ *device: *//p' | tr -d '
' | xargs | awk '{print $NF}') || true
        if [[ -n "$underlying" ]]; then
            luks_uuid=$(cryptsetup luksUUID "$underlying" 2>/dev/null || true)
        fi
        # Chroot fallback — read UUID from existing crypttab when device
        # detection fails. Only trust it if the entry already has a UUID.
        if [[ -z "$luks_uuid" ]]; then
            if [[ -f /etc/crypttab ]] && \
               awk -v l="${ROOTLABEL}" '$1==l && $2~/UUID=.+/ {found=1} END {exit !found}' \
               /etc/crypttab 2>/dev/null; then
                log_warn "Could not detect LUKS UUID from device — existing /etc/crypttab entry retained"
                _crypttab_trusted=1
            else
                error_exit "Could not determine LUKS UUID for /dev/mapper/${ROOTLABEL} and no valid /etc/crypttab to fall back to"
            fi
        fi
    fi

    # /etc/crypttab — write or correct. Always 'none' for credential field.
    if (( _crypttab_trusted )); then
        log "/etc/crypttab entry trusted (UUID unverifiable in this environment) — skipping rewrite"
    elif [[ -f /etc/crypttab ]]; then
        local entry_exists recorded_uuid
        entry_exists=$(awk -v l="${ROOTLABEL}" '$1==l {print "yes"; exit}' /etc/crypttab 2>/dev/null || true)
        recorded_uuid=$(awk -v l="${ROOTLABEL}" '$1==l {gsub(/UUID=/, "", $2); print $2; exit}' \
            /etc/crypttab 2>/dev/null || true)
        if [[ -z "$entry_exists" ]]; then
            log_warn "/etc/crypttab has no entry for ${ROOTLABEL} — appending"
            printf '%s\n' "${ROOTLABEL} UUID=${luks_uuid} none luks,discard" >> /etc/crypttab
            log "/etc/crypttab entry appended"
        elif [[ "$recorded_uuid" == "$luks_uuid" ]]; then
            log "/etc/crypttab UUID matches live device — ok"
        else
            log_warn "/etc/crypttab UUID stale ('${recorded_uuid}') — correcting to ${luks_uuid}"
            printf '%s\n' "${ROOTLABEL} UUID=${luks_uuid} none luks,discard" > /etc/crypttab
            chmod 0644 /etc/crypttab
            log "/etc/crypttab corrected"
        fi
    else
        printf '%s\n' "${ROOTLABEL} UUID=${luks_uuid} none luks,discard" > /etc/crypttab
        chmod 0644 /etc/crypttab
        log "/etc/crypttab written (UUID=${luks_uuid})"
    fi

    # /etc/dracut.conf.d/99-crypt-key.conf — only /etc/crypttab in initramfs.
    # No keyfile; dracut prompts for passphrase if TPM2 seal is broken.
    local expected_conf='install_items+=" /etc/crypttab "'
    local current_conf=""
    [[ -f /etc/dracut.conf.d/99-crypt-key.conf ]] && \
        current_conf=$(tr -s ' ' < /etc/dracut.conf.d/99-crypt-key.conf | tr -d '\n')
    local expected_norm
    expected_norm=$(printf '%s' "$expected_conf" | tr -s ' ' | tr -d '\n')
    if [[ "$current_conf" != "$expected_norm" ]]; then
        mkdir -p /etc/dracut.conf.d
        printf '%s\n' "$expected_conf" > /etc/dracut.conf.d/99-crypt-key.conf
        log "dracut crypt config written (install_items: /etc/crypttab)"
    else
        log "dracut crypt config up to date"
    fi
}


# _get_mok_fingerprint <der_file>
# Print the lowercase no-colon SHA1 fingerprint of a DER certificate.
_get_mok_fingerprint() {
    openssl x509 -in "$1" -inform DER -noout -fingerprint -sha1 2>/dev/null \
        | sed 's/.*=//' | tr -d ':' | tr '[:upper:]' '[:lower:]' || echo ""
}

# _current_key_enrolled — return 0 if MOK.der is enrolled in firmware.
# Uses mokutil --test-key which is the correct API for this check.
_current_key_enrolled() {
    local mok_der="$1"
    [[ ! -f "$mok_der" ]] && return 1
    mokutil --test-key "$mok_der" 2>/dev/null | grep -qi 'is already enrolled' || return 1
}

# _has_old_enrolled_keys — return 0 if any enrolled key does NOT match MOK.der.
_has_old_enrolled_keys() {
    local mok_der="$1"
    local local_fp
    local_fp=$(_get_mok_fingerprint "$mok_der") || local_fp=""
    [[ -z "$local_fp" ]] && return 1

    # Parse all SHA1 fingerprints from enrolled list
    local enrolled_fps
    enrolled_fps=$(mokutil --list-enrolled 2>/dev/null \
        | grep -i 'SHA1 Fingerprint' \
        | sed 's/.*: //' | tr -d ':' | tr '[:upper:]' '[:lower:]') || return 1

    while IFS= read -r fp; do
        [[ -z "$fp" ]] && continue
        [[ "$fp" != "$local_fp" ]] && return 0   # found a foreign key
    done <<< "$enrolled_fps"
    return 1
}

# _stage_mok_enrollment — stage MOK key enrollment via mokutil.
# Shared by reenroll_mok_keys, enroll_mok, and generate_uki (key rotation path).
#
# Behaviour:
#   - Current key already enrolled            → silent, nothing to do
#   - Current key not enrolled, none pending  → stage via mokutil --import
#   - Current key not enrolled, different key pending → clear pending, re-stage
#   - Current key not enrolled, same key pending      → already queued, skip
#
# Always warns if old (different) keys remain enrolled — user should run
# "gen-efi cleanup-mok" after confirming the new key.
_stage_mok_enrollment() {
    local mok_der="/etc/secureboot/keys/MOK.der"

    # Always copy DER to ESP — needed for MokManager manual fallback and TPM re-enroll
    cp "$mok_der" "$ESP/EFI/BOOT/MOK.der" || log_warn "Failed to copy MOK.der to ESP"

    # Current key already enrolled — nothing to do
    if _current_key_enrolled "$mok_der"; then
        log "MOK key already enrolled in firmware"
        # Warn if stale keys also exist (leftover from a previous rotation)
        if _has_old_enrolled_keys "$mok_der"; then
            log_warn "Old MOK keys detected in firmware — run: gen-efi cleanup-mok"
        fi
        return 0
    fi

    # Current key not enrolled — check pending queue
    local pending_fps
    pending_fps=$(mokutil --list-new 2>/dev/null \
        | grep -i 'SHA1 Fingerprint' \
        | sed 's/.*: //' | tr -d ':' | tr '[:upper:]' '[:lower:]') || pending_fps=""

    local local_fp
    local_fp=$(_get_mok_fingerprint "$mok_der") || local_fp=""

    if [[ -n "$local_fp" ]] && echo "$pending_fps" | grep -qx "$local_fp"; then
        # Correct key is already queued — just remind user
        log "MOK enrollment already pending for current key"
        log_warn "ACTION REQUIRED: reboot and confirm MOK enrollment in MokManager"
        return 0
    fi

    # A different key is pending — clear it and re-stage with current key
    if [[ -n "$pending_fps" ]]; then
        log_warn "Pending MOK enrollment is for a different key — clearing and re-staging"
        mokutil --revoke-import 2>/dev/null || log_warn "mokutil --revoke-import failed — proceeding anyway"
    fi

    # Stage enrollment
    _mokutil_hash_enroll "$mok_der"
    log_warn "ACTION REQUIRED: reboot and confirm MOK enrollment in MokManager"

    # Inform about old enrolled keys that will remain until cleanup
    if _has_old_enrolled_keys "$mok_der"; then
        log_warn "Old MOK keys remain enrolled — after reboot run: gen-efi cleanup-mok"
    fi
}

# cleanup_tpm2 — remove stale TPM2 LUKS keyslots left after re-enrolment.
#
# Each call to enroll-tpm2 adds a new TPM2 slot. The old slot is wiped
# automatically during enrol, but if that wipe failed (credential unavailable,
# older systemd) stale slots accumulate. This command finds all TPM2-type
# slots in the LUKS header and removes every one except the highest-numbered
# (most recently written), after confirming at least one healthy TPM2 slot
# exists so the system can still auto-unlock.
#
# Safe to run at any time after a successful enroll-tpm2.
cleanup_tpm2() {
    if in_chroot; then
        error_exit "cleanup-tpm2 must run on the live booted system, not inside a chroot"
    fi

    if [[ ! -e "/dev/mapper/${ROOTLABEL}" ]]; then
        error_exit "No LUKS mapper /dev/mapper/${ROOTLABEL} found — system does not appear to be encrypted"
    fi

    if ! command -v systemd-cryptenroll &>/dev/null; then
        error_exit "systemd-cryptenroll not found — install systemd"
    fi

    local underlying
    underlying=$(cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null \
        | sed -n 's/^ *device: *//p' | tr -d '
' | xargs | awk '{print $NF}') || true
    [[ -z "$underlying" ]] && error_exit "Could not determine underlying LUKS device for /dev/mapper/${ROOTLABEL}"

    # Collect all TPM2 slot numbers from the LUKS header
    local -a tpm2_slots=()
    local slot_num
    while IFS= read -r slot_num; do
        [[ -n "$slot_num" ]] && tpm2_slots+=("$slot_num")
    done < <(_tpm2_entry_token_ids "$underlying")

    if [[ ${#tpm2_slots[@]} -eq 0 ]]; then
        log "No TPM2 slots found in LUKS header — nothing to clean up"
        return 0
    fi

    if [[ ${#tpm2_slots[@]} -eq 1 ]]; then
        log "Only one TPM2 slot present (slot ${tpm2_slots[0]}) — nothing to clean up"
        return 0
    fi

    log "Found ${#tpm2_slots[@]} TPM2 slots: ${tpm2_slots[*]}"

    # Keep the highest-numbered slot (most recently enrolled), wipe the rest
    local keep_slot="${tpm2_slots[-1]}"
    log "Keeping slot ${keep_slot} (most recent) — wiping ${#tpm2_slots[@]}-1 stale slot(s)"

    local wiped=0 failed=0

    for slot_num in "${tpm2_slots[@]}"; do
        [[ "$slot_num" == "$keep_slot" ]] && continue
        log "Wiping stale TPM2 slot ${slot_num}..."
        local wipe_ok=0
        # Passphrase-only system — wipe via systemd-cryptenroll which will
        # prompt for the LUKS passphrase to authorize the slot removal.
        systemd-cryptenroll --wipe-slot="$slot_num" "$underlying" 2>/dev/null \
            && wipe_ok=1
        if (( wipe_ok )); then
            log "Slot ${slot_num} wiped"
            (( wiped++ ))
        else
            log_warn "Could not wipe slot ${slot_num} — remove manually:"
            log_warn "  cryptsetup luksKillSlot ${underlying} ${slot_num}"
            (( failed++ ))
        fi
    done

    if (( wiped > 0 )); then
        log "${wiped} stale TPM2 slot(s) removed"
    fi
    if (( failed > 0 )); then
        log_warn "${failed} slot(s) could not be removed automatically — see above for manual commands"
    fi
}

# remove_tpm2 — fully disable TPM2 auto-unlock by wiping every TPM2-backed
# LUKS slot, not just stale ones. Unlike cleanup_tpm2 (which keeps the newest
# slot so auto-unlock keeps working after re-enrollment), this is for a user
# who wants to go back to passphrase-only unlock entirely.
#
# Refuses to run if no passphrase slot would be left — wiping every unlock
# method would make the disk permanently inaccessible.
remove_tpm2() {
    if in_chroot; then
        error_exit "remove-tpm2 must run on the live booted system, not inside a chroot"
    fi

    if [[ ! -e "/dev/mapper/${ROOTLABEL}" ]]; then
        error_exit "No LUKS mapper /dev/mapper/${ROOTLABEL} found — system does not appear to be encrypted"
    fi

    if ! command -v systemd-cryptenroll &>/dev/null; then
        error_exit "systemd-cryptenroll not found — install systemd"
    fi

    local underlying
    underlying=$(cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null \
        | sed -n 's/^ *device: *//p' | tr -d '
' | xargs | awk '{print $NF}') || true
    [[ -z "$underlying" ]] && error_exit "Could not determine underlying LUKS device for /dev/mapper/${ROOTLABEL}"

    # systemd-cryptenroll's own slot listing (SLOT/TYPE columns) is the
    # authoritative source for slot type — more reliable than hand-parsing
    # `cryptsetup luksDump` token entries, whose token index does not
    # necessarily match the keyslot index it's bound to.
    local slot_table
    slot_table=$(systemd-cryptenroll "$underlying" 2>/dev/null) \
        || error_exit "Could not list LUKS slots on ${underlying}"

    local tpm2_count non_tpm2_count
    tpm2_count=$(awk 'NR>1 && $2=="tpm2" {c++} END{print c+0}' <<< "$slot_table")
    non_tpm2_count=$(awk 'NR>1 && $2!="tpm2" {c++} END{print c+0}' <<< "$slot_table")

    if [[ "$tpm2_count" -eq 0 ]]; then
        log "No TPM2 slots enrolled — nothing to remove"
        return 0
    fi

    if [[ "$non_tpm2_count" -eq 0 ]]; then
        error_exit "Refusing to remove TPM2 — it is the only enrolled unlock method. Add a passphrase slot first: systemd-cryptenroll --password ${underlying}"
    fi

    log "Found ${tpm2_count} TPM2 slot(s); ${non_tpm2_count} other slot(s) (e.g. passphrase) will remain"
    local confirm
    # || confirm="": read exits nonzero on EOF (non-interactive invocation,
    # stdin redirected from /dev/null) -- a normal, non-error condition here.
    read -r -p "This permanently disables TPM2 auto-unlock — you will need to enter a passphrase on every boot. Continue? [y/N]: " confirm || confirm=""
    if [[ "${confirm,,}" != y* ]]; then
        log "Cancelled — no changes made"
        return 0
    fi

    log "Removing all TPM2 slots (you will be prompted for your LUKS passphrase to authorize)..."
    systemd-cryptenroll --wipe-slot=tpm2 "$underlying" \
        || error_exit "Failed to wipe TPM2 slots"

    log "TPM2 auto-unlock removed — the disk now requires a passphrase at every boot"
}

# cleanup_mok — delete enrolled MOK keys that don't match the current MOK.der.
#
# Safe to run only AFTER the new key has been confirmed enrolled in firmware.
# Deletes stale keys left over from a key rotation (e.g. image shipped with
# a new key replacing the old one).
#
# Each deletion is staged via mokutil --delete and confirmed in MokManager on
# the next reboot — same one-time prompt as enrollment.
cleanup_mok() {
    if in_chroot; then
        error_exit "cleanup-mok must run on the live booted system, not inside a chroot"
    fi

    local mok_der="/etc/secureboot/keys/MOK.der"
    [[ ! -f "$mok_der" ]] && error_exit "MOK.der not found at ${mok_der}"

    # Ensure current key is enrolled before deleting anything
    if ! _current_key_enrolled "$mok_der"; then
        error_exit "Current MOK key is not yet enrolled — enroll it first (reboot and confirm MokManager), then run cleanup-mok"
    fi

    if ! _has_old_enrolled_keys "$mok_der"; then
        log "No old MOK keys to clean up — firmware is up to date"
        return 0
    fi

    local local_fp
    local_fp=$(_get_mok_fingerprint "$mok_der") || local_fp=""

    local deleted=0

    # mokutil --export writes each enrolled cert as MoK-0001, MoK-0002 etc into CWD.
    # Work in a temp dir so exported files don't land in an unpredictable location.
    local export_dir
    export_dir=$(mktemp -d)
    # Run export in a known CWD so MoK-* files land predictably
    pushd "$export_dir" >/dev/null
    mokutil --export 2>/dev/null || true
    popd >/dev/null
    for cert_file in "$export_dir"/MoK-*; do  # files exported directly into export_dir
        [[ -f "$cert_file" ]] || continue
        local fp
        fp=$(openssl x509 -in "$cert_file" -inform DER -noout -fingerprint -sha1 2>/dev/null \
            | sed 's/.*=//' | tr -d ':' | tr '[:upper:]' '[:lower:]' || echo "")
        if [[ -n "$fp" && "$fp" != "$local_fp" ]]; then
            log "Staging deletion of old key: ${fp}"
            local tmp_hash_del tmp_err_del
            tmp_hash_del=$(mktemp)
            tmp_err_del=$(mktemp)
            if mokutil --generate-hash=shanios > "$tmp_hash_del" 2>"$tmp_err_del" && \
               mokutil --delete "$cert_file" --hash-file "$tmp_hash_del" >"$tmp_err_del" 2>&1; then
                (( deleted++ ))
            else
                log_warn "Failed to stage deletion for ${fp}: $(cat "$tmp_err_del" 2>/dev/null)"
                log_warn "Manual removal: mokutil --delete <key.der>"
            fi
            rm -f "$tmp_hash_del" "$tmp_err_del"
        fi
    done
    rm -rf "$export_dir"

    if (( deleted > 0 )); then
        log_warn "ACTION REQUIRED: reboot and confirm MOK key deletion in MokManager (${deleted} old key(s) staged for removal)"
    else
        log_warn "Could not automatically stage old key deletion — remove manually via MokManager"
        log_warn "  List enrolled: mokutil --list-enrolled"
        log_warn "  Delete a key:  mokutil --delete <key.der>"
    fi
}


# update_bootloader — update shim and systemd-boot on the ESP if the source
# binaries are newer than what is currently installed. Re-signs after update.
# configure.sh installs these at install time; gen-efi.sh keeps them current
# on subsequent kernel/systemd updates since bootctl update would deploy
# an unsigned binary on this immutable signed system.
# _pe_valid — return 0 if file has a valid PE DOS header ("MZ" magic), 1 otherwise.
_pe_valid() {
    local magic
    magic=$(dd if="$1" bs=2 count=1 2>/dev/null | od -A n -t x1 | tr -d ' \n' || echo "")
    [[ "$magic" == "4d5a" ]]
}

# update_bootloader [force]
# Without "force": copy only when source is newer than destination.
# With    "force": also restore if destination is missing or has an invalid PE header
#                  (used by enroll_mok to recover from a corrupted binary).
update_bootloader() {
    local force="${1:-}"
    local shim_src="/usr/share/shim-signed/shimx64.efi"
    local shim_dst="${ESP}/EFI/BOOT/BOOTX64.EFI"
    local sdboot_src="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
    local sdboot_dst="${ESP}/EFI/BOOT/grubx64.efi"
    local mmx64_src="/usr/share/shim-signed/mmx64.efi"
    local mmx64_dst="${ESP}/EFI/BOOT/mmx64.efi"
    local updated=0

    # Normally already there (bootctl install / the original os-installer run
    # created it), but don't assume it — a wiped/replaced/freshly-initialized
    # ESP has no EFI/BOOT at all, and every cp below would otherwise fail with
    # a raw "No such file or directory" instead of just creating it.
    mkdir -p "${ESP}/EFI/BOOT"

    # shim (BOOTX64.EFI) — Microsoft-signed, never re-signed by us
    if [[ -f "$shim_src" ]]; then
        local shim_needs_copy=0
        [[ ! -f "$shim_dst" || "$shim_src" -nt "$shim_dst" ]] && shim_needs_copy=1
        [[ "$force" == "force" && -f "$shim_dst" ]] && ! _pe_valid "$shim_dst" && shim_needs_copy=1
        if (( shim_needs_copy )); then
            log "Updating shim: ${shim_dst}"
            cp "$shim_src" "$shim_dst" || error_exit "Failed to copy shim"
            updated=1
        else
            log "shim is up to date"
        fi
    else
        log_warn "shim source not found at ${shim_src} — skipping shim update"
    fi

    # MokManager (mmx64.efi) — not signed, shim verifies via its own hash
    if [[ -f "$mmx64_src" ]]; then
        local mmx64_needs_copy=0
        [[ ! -f "$mmx64_dst" || "$mmx64_src" -nt "$mmx64_dst" ]] && mmx64_needs_copy=1
        [[ "$force" == "force" && -f "$mmx64_dst" ]] && ! _pe_valid "$mmx64_dst" && mmx64_needs_copy=1
        if (( mmx64_needs_copy )); then
            log "Updating MokManager: ${mmx64_dst}"
            cp "$mmx64_src" "$mmx64_dst" || error_exit "Failed to copy mmx64.efi"
            updated=1
        else
            log "MokManager is up to date"
        fi
    else
        log_warn "mmx64.efi source not found at ${mmx64_src} — skipping MokManager update"
    fi

    # systemd-boot (grubx64.efi — loaded by shim as second-stage bootloader)
    if [[ -f "$sdboot_src" ]]; then
        local sdboot_needs_copy=0
        [[ ! -f "$sdboot_dst" || "$sdboot_src" -nt "$sdboot_dst" ]] && sdboot_needs_copy=1
        if [[ "$force" == "force" && -f "$sdboot_dst" ]] && ! _pe_valid "$sdboot_dst"; then
            log_warn "grubx64.efi has invalid PE header — restoring from source"
            sdboot_needs_copy=1
        fi
        if (( sdboot_needs_copy )); then
            log "Updating systemd-boot: ${sdboot_dst}"
            cp "$sdboot_src" "$sdboot_dst" || error_exit "Failed to copy systemd-boot"
            sign_efi_binary "$sdboot_dst"
            updated=1
        else
            log "systemd-boot is up to date"
        fi
    else
        log_warn "systemd-boot source not found at ${sdboot_src} — skipping bootloader update"
    fi

    [[ $updated -eq 1 ]] && log "Bootloader update complete" || log "All bootloader components up to date"
}

# generate_uki generates the UKI image for the given slot.
generate_uki() {
    local slot="$1"

    # VALIDATE target slot
    validate_target_slot "$slot" || error_exit "Slot validation failed"

    # Ensure keys exist — generate if missing
    ensure_mok_keys

    # Ensure ESP is mounted before we start
    ensure_esp_mounted
    mkdir -p "$EFI_DIR"

    # If keys were just generated, re-sign existing EFI binaries and stage enrollment
    # now that ESP is mounted. reenroll_mok_keys calls update_bootloader force
    # internally, so skip the regular update_bootloader call below in that case.
    if [[ $MOK_KEYS_GENERATED -eq 1 ]]; then
        reenroll_mok_keys
    else
        # Update shim and systemd-boot on the ESP if source binaries are newer.
        update_bootloader
    fi

    local kernel_ver
    kernel_ver=$(get_kernel_version)
    log "Using kernel: $kernel_ver"
    local uki_path="$EFI_DIR/${OS_NAME}-${slot}.efi"

    # Now that uki_path is defined, arm the EXIT trap to clean up tmp files
    # and unmount ESP if we mounted it.
    trap 'cleanup_esp; rm -f "${CMDLINE_FILE}.tmp" "${uki_path}.tmp" "${uki_path}.tmp.signed.tmp" "${uki_path}.tmp.orig.tmp"' EXIT

    # Detect the LUKS UUID once and share it between ensure_crypttab and
    # generate_cmdline so both use the identical value.
    #
    # Resolution priority:
    #   1. Live device via cryptsetup status + luksUUID — most authoritative.
    #   2. /etc/crypttab UUID field — chroot fallback: cryptsetup status inside
    #      a chroot returns the host device path (e.g. /dev/sda3) which is not
    #      accessible to luksUUID inside the chroot namespace. The crypttab
    #      written by configure.sh at install time and persisted in the overlay
    #      is the ground truth in this case.
    local shared_luks_uuid=""
    if [[ -e "/dev/mapper/${ROOTLABEL}" ]]; then
        local _underlying
        _underlying=$(cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null \
            | sed -n 's/^ *device: *//p' | tr -d '
' | xargs | awk '{print $NF}') || true
        if [[ -n "$_underlying" ]]; then
            shared_luks_uuid=$(cryptsetup luksUUID "$_underlying" 2>/dev/null || true)
        fi

        # Chroot fallback: if luksUUID failed, read from existing crypttab.
        if [[ -z "$shared_luks_uuid" && -f /etc/crypttab ]]; then
            shared_luks_uuid=$(awk -v l="$ROOTLABEL" \
                '$1==l { gsub(/UUID=/, "", $2); print $2; exit }' \
                /etc/crypttab 2>/dev/null || true)
            [[ -n "$shared_luks_uuid" ]] && \
                log "LUKS UUID sourced from /etc/crypttab fallback: $shared_luks_uuid"
        fi

        [[ -z "$shared_luks_uuid" ]] && \
            log_warn "Could not detect LUKS UUID — ensure_crypttab will handle fallback"

        # ensure_crypttab before generate_cmdline — crypttab must exist in
        # the initramfs. Always run it: even if UUID detection failed, it must
        # ensure a valid crypttab exists (e.g. after /etc wipe). It handles
        # its own fallback when UUID is empty.
        ensure_crypttab "$shared_luks_uuid"
    fi

    local cmdline_rc=0
    generate_cmdline "$slot" "$shared_luks_uuid" || cmdline_rc=$?
    if (( cmdline_rc == 2 )); then
        log_warn "Cmdline generation fell back to existing file — UKI will be built with previous cmdline"
    elif (( cmdline_rc != 0 )); then
        error_exit "generate_cmdline failed unexpectedly (rc=${cmdline_rc})"
    fi
    local kernel_cmdline
    kernel_cmdline=$(<"$CMDLINE_FILE")
    if [[ -z "$kernel_cmdline" ]]; then
        error_exit "Kernel command line is empty."
    fi

    # Warn if the ESP is running low on free space — dracut's UKI bundle
    # (kernel + initramfs + ucode + signed PE) needs ~200MB headroom.
    local avail_kb
    avail_kb=$(df -Pk "$ESP" 2>/dev/null | awk 'NR==2{print $4}')
    if [[ -n "$avail_kb" && "$avail_kb" -lt 200000 ]]; then
        log_warn "ESP has less than ~200MB free (${avail_kb}K) — UKI generation may fail"
    fi

    dracut --force --uefi --kver "$kernel_ver" --kernel-cmdline "$kernel_cmdline" "${uki_path}.tmp" || error_exit "dracut failed"
    sign_efi_binary "${uki_path}.tmp"
    mv "${uki_path}.tmp" "$uki_path" || error_exit "Failed to move signed UKI into place"

    # Key rotation: if the current key is not yet enrolled in firmware, stage
    # enrollment automatically. Silent when already enrolled (common case).
    # Runs in chroot too — shani-deploy bind-mounts /sys so mokutil can reach
    # the live EFI variable store via /sys/firmware/efi/efivars.
    # Non-fatal: UKI is already built and signed at this point; a mokutil
    # failure (e.g. read-only efivars in chroot) must not fail the whole deploy.
    _stage_mok_enrollment || log_warn "MOK enrollment staging encountered an issue — UKI was built and signed successfully"

    # Clear the EXIT trap before returning — uki_path is local and would be
    # unbound when the trap fires on process exit. Call cleanup_esp explicitly
    # here so the ESP is still unmounted if we mounted it.
    trap - EXIT
    cleanup_esp
}


# enroll_mok — stage MOK enrollment without rebuilding the UKI.
#
# Use this when:
#   - The MOK key was regenerated (keypair changed) but UKIs are otherwise valid
#   - The enrolled MOK in firmware does not match the local MOK.der
#   - Secure Boot was enabled and the key needs enrolling for the first time
#
# What it does:
#   1. Ensures MOK keypair exists (generates one if missing)
#   2. Mounts ESP temporarily if needed
#   3. Re-signs all EFI binaries on the ESP with the current MOK key
#      (BOOTX64.EFI/shim is NOT re-signed — it is Microsoft-signed)
#   4. Copies MOK.der to the ESP so MokManager can present it at next boot
#   5. Stages enrollment via mokutil --import --hash-file
#
# After running: reboot and confirm MOK enrollment in the MokManager UEFI prompt.
# Note: does NOT rebuild UKIs — run 'gen-efi configure <slot>' if UKIs also need
# to be regenerated (e.g. after a full keypair replacement).
enroll_mok() {
    # Cannot run in chroot — needs live ESP and mokutil talking to real firmware
    if in_chroot; then
        error_exit "enroll-mok must run on the live booted system, not inside a chroot"
    fi

    # Keys must already exist — enroll-mok only enrolls, it does not generate.
    # Generating keys without rebuilding UKIs would enroll a key that does not
    # match the signatures on the existing ESP binaries, causing Secure Boot to
    # reject them at boot.
    # If keys are missing: run "gen-efi configure <slot>" first (generates keys
    # and rebuilds UKIs with them), then run "gen-efi enroll-mok".
    if [[ ! -f "$MOK_KEY" || ! -f "$MOK_CRT" ]]; then
        error_exit "MOK keys not found at ${MOK_KEY} / ${MOK_CRT}\n"\
"  Keys must exist before enrolling. Run: gen-efi configure <slot>\n"\
"  That will generate the keys and rebuild the UKIs. Then run: gen-efi enroll-mok"
    fi

    # Validate MOK.der — regenerate from MOK.crt if missing or corrupt.
    # Keys are confirmed present above so this only runs the DER check.
    ensure_mok_keys

    # Mount ESP if needed
    trap 'cleanup_esp' EXIT
    ensure_esp_mounted
    mkdir -p "$EFI_DIR"

    # Restore any corrupt bootloader binaries, update if source is newer,
    # then re-sign everything — all handled by update_bootloader force.
    update_bootloader force

    # Re-sign any UKIs already on the ESP (update_bootloader only covers grubx64.efi)
    for slot in blue green; do
        local uki="$EFI_DIR/${OS_NAME}-${slot}.efi"
        if [[ -f "$uki" ]]; then
            log "Re-signing ${uki}"
            ( sign_efi_binary "$uki" ) || log_warn "Failed to re-sign ${uki} — continuing"
        fi
    done

    # Stage MOK enrollment
    _stage_mok_enrollment || log_warn "MOK enrollment staging encountered an issue — EFI binaries were re-signed successfully"

    trap - EXIT
    cleanup_esp
}

# _tpm2_pcrlock_policy_path — print the path of a systemd pcrlock policy, if any.
#
# The two paths below are systemd's own discovery order
# (tpm2_pcrlock_search_file(), v255), not a guess — hardcoding anything else
# would enroll against a different file than cryptenroll would auto-select.
# Returns 1 rather than error_exit when no policy exists: that is a normal
# state without a pcrlock phase in the initramfs, and the caller must fall
# back to the literal PCR pin rather than abort enrollment.
_tpm2_pcrlock_policy_path() {
    local candidate
    for candidate in /run/systemd/pcrlock.json /var/lib/systemd/pcrlock.json; do
        if [[ -f "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

# _tpm2_entry_token_ids <luks-device> — numeric ids of every TPM2 entry token
# already enrolled, one per line, numerically ordered.
#
# Reads luksDump's "Tokens:" block, NOT `cryptsetup token list` — that
# subcommand does not exist in cryptsetup 2.7.0 (add|remove|import|export only).
# Its failure was silent: an empty result is indistinguishable from "nothing
# enrolled", so a re-enrollment would have created a fresh token and stranded
# the old one still sealed against the previous policy.
#
# The id is $1 with the colon stripped, not gensub(): gensub is a gawk
# extension and awk here is mawk, where an undefined function is FATAL. That
# same trap shipped in cleanup_tpm2() and made `cleanup-tpm2` report "No TPM2
# slots found" and exit 0 on every mawk system.
_tpm2_entry_token_ids() {
    local dev="$1" current=""
    [[ -n "$dev" ]] || return 0
    cryptsetup luksDump "$dev" 2>/dev/null \
        | awk '
            /^Tokens:/ { in_tokens=1 }
            in_tokens && /^[[:space:]]+[0-9]+:/ { current=$1; sub(/:.*/, "", current) }
            in_tokens && current && /systemd-tpm2|"type".*tpm2/ { print current; current="" }
        ' 2>/dev/null | sort -n || true
}

# enroll_tpm2 — enroll the TPM2 chip into the LUKS2 volume for automatic unlock.
#
# Must run on the LIVE booted system (not in a chroot) — it talks to real TPM
# hardware and seals against current PCR values.
#
# PCR policy (matches wiki.shani.dev instructions):
#   With Secure Boot:    PCR 0+7
#     PCR 0 — firmware/BIOS measurements (detects firmware tampering)
#     PCR 7 — Secure Boot state (UEFI db/dbx/pk certificates)
#   Without Secure Boot: PCR 0 only
#
# The sealed key is released only if the firmware and Secure Boot state
# match exactly what was recorded at enrollment time. An attacker with a
# different boot chain cannot unseal the key.
#
# Your LUKS passphrase remains valid as a fallback at all times.
# Re-enroll after: firmware updates, enabling/disabling Secure Boot, MOK changes.
enroll_tpm2() {
    # --stdin [--with-pin]: no prompts. The passphrase (and PIN) go to
    # systemd-cryptenroll through its own $PASSWORD / $NEWPIN variables,
    # never argv. Read before anything else can touch stdin.
    local from_stdin=0 want_pin=0 a
    for a in "$@"; do
        case "$a" in
            --stdin) from_stdin=1 ;;
            --with-pin) want_pin=1 ;;
            *) error_exit "enroll-tpm2: unknown option $a" ;;
        esac
    done
    if (( want_pin && !from_stdin )); then error_exit "--with-pin goes with --stdin"; fi
    if (( from_stdin )); then
        IFS= read -r PASSWORD || true
        [[ -n "${PASSWORD:-}" ]] || error_exit "enroll-tpm2 --stdin: no passphrase on stdin"
        export PASSWORD
        if (( want_pin )); then
            IFS= read -r NEWPIN || true
            [[ -n "${NEWPIN:-}" ]] || error_exit "enroll-tpm2 --stdin --with-pin: no PIN on stdin"
            export NEWPIN
        fi
    fi
    # Must run on live system — TPM hardware not accessible in chroot
    if in_chroot; then
        error_exit "enroll-tpm2 must run on the live booted system, not inside a chroot"
    fi

    # Encryption must be active
    if [[ ! -e "/dev/mapper/${ROOTLABEL}" ]]; then
        error_exit "No LUKS mapper /dev/mapper/${ROOTLABEL} found — system does not appear to be encrypted"
    fi

    # systemd-cryptenroll required
    if ! command -v systemd-cryptenroll &>/dev/null; then
        error_exit "systemd-cryptenroll not found — install systemd (tpm2-tss must also be installed)"
    fi

    # Verify TPM2 device is present
    log "Checking TPM2 device..."
    if ! { systemd-cryptenroll --tpm2-device=list 2>/dev/null || true; } | grep -q .; then
        error_exit "No TPM2 device found — ensure TPM 2.0 is enabled in BIOS/UEFI"
    fi

    # Derive the underlying LUKS block device
    local underlying
    underlying=$(cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null \
        | sed -n 's/^ *device: *//p' | tr -d '
' | xargs | awk '{print $NF}') || true
    [[ -z "$underlying" ]] && error_exit "Could not determine underlying LUKS device for /dev/mapper/${ROOTLABEL}"
    log "LUKS device: ${underlying}"

    # Check LUKS KDF — argon2id is required for good security.
    # pbkdf2 (the old default) is orders of magnitude weaker against GPU brute-force.
    # Warn and advise conversion; do not block enrollment since the passphrase slot
    # still works and the user may convert separately.
    # || true: the surrounding code is explicitly "warn and continue" (see
    # comment above) -- a bare luksDump failure must not defeat that intent
    # by crashing the whole script via set -e instead.
    local kdf
    kdf=$(cryptsetup luksDump "$underlying" 2>/dev/null         | awk '/^\s+PBKDF:/ {print $2; exit}') || true
    if [[ -z "$kdf" ]]; then
        log_warn "LUKS KDF is unknown — could not parse luksDump output"
        log_warn "Verify with: cryptsetup luksDump ${underlying} | grep PBKDF"
    elif [[ "$kdf" != "argon2id" ]]; then
        log_warn "LUKS KDF is ${kdf} (argon2id preferred) — re-encrypt passphrase slot for stronger brute-force resistance:"
        log_warn "  cryptsetup luksConvertKey --pbkdf argon2id ${underlying}"
    else
        log "LUKS KDF: ${kdf} ✓"
    fi

    # A pcrlock policy supersedes the literal mask: cryptenroll only installs
    # its default PCR pin when no policy is present (`auto_hash_pcr_values &&
    # !arg_tpm2_pcrlock`, v255 cryptenroll.c:552), so --tpm2-pcrlock replaces it
    # rather than adding to it. Passing --tpm2-pcrs alongside it would defeat
    # the point, so the two are mutually exclusive below.
    local pcrlock_policy=""
    local pcrs
    local sb_state
    if pcrlock_policy="$(_tpm2_pcrlock_policy_path)"; then
        log "Found systemd pcrlock policy: ${pcrlock_policy} — locking against the policy"
    else
        pcrlock_policy=""
        log_warn "No pcrlock policy found — falling back to a literal PCR mask."
        log_warn "A policy is more durable (it survives MOK/Secure Boot changes that"
        log_warn "invalidate a literal PCR 7 pin), but it is produced by systemd's"
        log_warn "pcrlock phase in the initramfs, which is not installed here."
    fi

    sb_state=$(mokutil --sb-state 2>/dev/null || true)
    if [[ "$sb_state" == *"SecureBoot enabled"* ]]; then
        pcrs="0+7"
        log "Secure Boot is enabled — using PCR policy: ${pcrs} (firmware + Secure Boot state)"
    else
        pcrs="0"
        log_warn "Secure Boot is not enabled — using PCR policy: ${pcrs} (firmware only)"
        log_warn "Without Secure Boot, an attacker with physical access could replace the bootloader to steal the key"
        log_warn "Consider enabling Secure Boot for maximum protection"
    fi

    log "Enrolling TPM2..."
    # Passphrase-only system — always prompt interactively.
    # Also ask whether to require a TPM2 PIN at boot. A PIN means the TPM
    # will not unseal without user input even when PCRs match, giving a
    # second factor. Without it, any boot on matching hardware auto-unlocks.
    local tpm2_pin_flag=""
    local use_tpm2_pin
    # || use_tpm2_pin="": same EOF reasoning as remove_tpm2()'s confirm read.
    if (( from_stdin )); then
        (( want_pin )) && use_tpm2_pin=Y || use_tpm2_pin=N
    else
        read -r -p "Require a TPM2 PIN at boot? [y/N]: " use_tpm2_pin || use_tpm2_pin=""
    fi
    use_tpm2_pin="${use_tpm2_pin:-N}"
    if [[ "${use_tpm2_pin^^}" == "Y" ]]; then
        tpm2_pin_flag="--tpm2-with-pin=yes"
        log "TPM2 PIN will be required at boot"
    else
        log "TPM2 PIN not set — disk will unlock automatically on matching hardware"
    fi
    (( from_stdin )) || log "You will be prompted for your LUKS passphrase"

    # --tpm2-public-key-pcrs= is required (empty) whenever a pcrlock policy is
    # used: tpm2_pcr_seal() refuses a pcrlock policy combined with a non-zero
    # public-key PCR mask (EOPNOTSUPP), and that mask otherwise defaults to PCR
    # 11. An empty argument clears it (tpm2_parse_pcr_argument_to_mask).
    local -a pcr_args=()
    if [[ -n "$pcrlock_policy" ]]; then
        pcr_args=(--tpm2-pcrlock="$pcrlock_policy" --tpm2-public-key-pcrs=)
    else
        pcr_args=(--tpm2-pcrs="$pcrs")
    fi

    # Re-enroll every existing TPM2 entry token in place. Omitting
    # --entry-token creates a *new* token and leaves the old one stale, so
    # blue/green would keep unlocking under the previous policy.
    local -a entry_tokens=()
    local tok
    while IFS= read -r tok; do
        [[ -n "$tok" ]] && entry_tokens+=("$tok")
    done < <(_tpm2_entry_token_ids "$underlying")

    if [[ ${#entry_tokens[@]} -eq 0 ]]; then
        log "No existing TPM2 entry token — enrolling a new one"
        systemd-cryptenroll \
            --tpm2-device=auto \
            "${pcr_args[@]}" \
            ${tpm2_pin_flag:+"$tpm2_pin_flag"} \
            "$underlying" \
            || error_exit "TPM2 enrollment failed"
        log "TPM2 enrolled successfully"
    else
        log "Re-enrolling ${#entry_tokens[@]} existing TPM2 entry token(s): ${entry_tokens[*]}"
        for tok in "${entry_tokens[@]}"; do
            log "Enrolling entry token ${tok}..."
            systemd-cryptenroll \
                --tpm2-device=auto \
                --entry-token="$tok" \
                "${pcr_args[@]}" \
                ${tpm2_pin_flag:+"$tpm2_pin_flag"} \
                "$underlying" \
                || error_exit "TPM2 enrollment failed for entry token ${tok}"
        done
        log "TPM2 enrolled successfully in ${#entry_tokens[@]} entry token(s)"
    fi
    if [[ -n "$pcrlock_policy" ]]; then
        log "Locked against pcrlock policy: ${pcrlock_policy}"
    else
        log "Locked against literal PCR policy: ${pcrs}"
    fi
    log "The disk will unlock automatically on next boot"
    log ""
    log "Important reminders:"
    log "  - Your LUKS passphrase remains valid as fallback"
    log "  - Re-enroll after firmware updates, Secure Boot changes, or MOK changes:"
    log "      gen-efi enroll-tpm2"
    log "  - If re-enrolling, clean up stale slots afterwards:"
    log "      gen-efi cleanup-tpm2"
    log "  - To remove TPM enrollment entirely:"
    log "      gen-efi remove-tpm2"
    log "  - Verify enrollment:"
    log "      cryptsetup luksDump ${underlying} | grep systemd-tpm2"
}

# tpm2-status --json: what a GUI shows on its encryption page. Read-only.
tpm2_status_json() {
    local enc=false tpm=false enrolled=false pin=false sb=false slots=0 dev="" dump=""
    # luks_keyslots starts EMPTY, not 0. On the unencrypted path the whole
    # parsing block below is skipped, so an initialiser of 0 was emitted
    # verbatim as a real count for a disk with no LUKS header at all. Empty
    # flows into ${luks_keyslots:-null} and reports "not determined", which is
    # what an absent header actually means.
    local luks_version="" luks_cipher="" luks_kdf="" luks_keyslots=""
    if [[ -e "/dev/mapper/${ROOTLABEL}" ]]; then
        enc=true
    fi
    if command -v systemd-cryptenroll &>/dev/null \
       && { systemd-cryptenroll --tpm2-device=list 2>/dev/null || true; } | grep -q '/dev/'; then
        tpm=true
    fi
    if [[ $enc == true ]]; then
        dev=$(cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null | sed -n 's/^ *device: *//p' | awk '{print $NF}' || true)
        if [[ -n "$dev" ]]; then
            dump=$(cryptsetup luksDump "$dev" 2>/dev/null || true)
        fi
        slots=$(grep -cE '^[[:space:]]+[0-9]+: systemd-tpm2' <<<"$dump" || true)
        if (( slots > 0 )); then
            enrolled=true
        fi
        if grep -qE 'tpm2-pin:[[:space:]]+true' <<<"$dump"; then
            pin=true
        fi
        # Cipher/KDF/keyslot detail for the same encryption page, read out of
        # the luksDump text already collected above -- no extra cryptsetup
        # invocation, so the AUTH_SELF, wheel-gated pkexec exec rule for
        # gen-efi still covers the whole path. LUKS2 states "Cipher:"/"PBKDF:"
        # per keyslot, LUKS1 states "Cipher name:"/"Hash spec:"; first match
        # wins, and whatever the dump does not state stays ""/0. A guessed
        # cipher or KDF would be worse than an empty one: a GUI cannot tell a
        # reported value from a real one.
        luks_version=$(awk '/^Version:/ { sub(/^Version:[[:space:]]*/, ""); print; exit }' <<<"$dump")
        luks_cipher=$(awk '/^Cipher name:|^[[:space:]]+Cipher:/ { sub(/^[[:space:]]*(Cipher name|Cipher):[[:space:]]*/, ""); print; exit }' <<<"$dump")
        luks_kdf=$(awk '/^Hash spec:|^[[:space:]]+PBKDF:/ { sub(/^[[:space:]]*(Hash spec|PBKDF):[[:space:]]*/, ""); print; exit }' <<<"$dump")
        # LUKS2 lists keyslots as "  0: luks2", and only ones that exist.
        # LUKS1 uses a different heading - "Key Slot 0: ENABLED" - and ALWAYS
        # lists all eight slots, seven of them DISABLED, so counting the lines
        # would report 8 keyslots on a volume with one. Only ENABLED counts.
        # Counting only the LUKS2 form reported 0 on a LUKS1 disk that had one,
        # and `${x:-0}` turned that into a literal 0 the GUI printed as "0
        # keyslots in use": a claim about what protects the disk, derived from a
        # field never read. So both shapes are counted, and NEITHER matching
        # prints nothing, which becomes JSON null and reads as "Not available".
        luks_keyslots=$(awk '/^Keyslots:[[:space:]]*$/ { in_ks=1; next }
            /^[A-Za-z][A-Za-z ]*:[[:space:]]*$/ { in_ks=0 }
            in_ks && /^[[:space:]]+[0-9]+: luks[0-9]/ { n++ }
            /^Key Slot [0-9]+: ENABLED/ { l1++ }
            END { if (n > 0) print n; else if (l1 > 0) print l1; else print "" }' <<<"$dump")
    fi
    if [[ "$(mokutil --sb-state 2>/dev/null || true)" == *"SecureBoot enabled"* ]]; then
        sb=true
    fi
    # jq, not printf concatenation: the values above are slices of
    # free-form cryptsetup text, and a TAB, quote or backslash in any of them
    # would otherwise emit a document no parser accepts.
    jq -nc \
        --argjson encrypted "$enc" \
        --argjson tpm2_present "$tpm" \
        --argjson tpm2_enrolled "$enrolled" \
        --argjson tpm2_slots "${slots:-0}" \
        --argjson tpm2_pin "$pin" \
        --argjson secure_boot "$sb" \
        --arg luks_device "$dev" \
        --arg luks_version "$luks_version" \
        --arg luks_cipher "$luks_cipher" \
        --arg luks_kdf "$luks_kdf" \
        --argjson luks_keyslots_in_use "${luks_keyslots:-null}" \
        '{encrypted: $encrypted, tpm2_present: $tpm2_present, tpm2_enrolled: $tpm2_enrolled,
          tpm2_slots: $tpm2_slots, tpm2_pin: $tpm2_pin, secure_boot: $secure_boot,
          luks_device: $luks_device, luks_version: $luks_version, luks_cipher: $luks_cipher,
          luks_kdf: $luks_kdf, luks_keyslots_in_use: $luks_keyslots_in_use}'
}

# pcrlock_status_json — which PCR policy the volume is actually locked against,
# and whether a pcrlock policy exists to enroll one. Read-only, like
# tpm2_status_json. An undeterminable field is null, never a default:
# enrolled_mode asserts what protects the disk, and a wrong one is worse than
# an absent one.
pcrlock_status_json() {
    local dev="" dump="" policy_path="" literal="" policy_hash="" mode=""
    local has_policy=false entry_json='[]' tok
    local -a entry_tokens=()

    if [[ -e "/dev/mapper/${ROOTLABEL}" ]]; then
        dev=$(cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null \
            | sed -n 's/^ *device: *//p' | awk '{print $NF}' || true)
        if [[ -n "$dev" ]]; then
            dump=$(cryptsetup luksDump "$dev" 2>/dev/null || true)
        fi
    fi

    if policy_path="$(_tpm2_pcrlock_policy_path)"; then
        has_policy=true
    else
        policy_path=""
    fi

    if [[ -n "$dump" ]]; then
        if grep -qE '^[[:space:]]*tpm2-pcrlock:[[:space:]]*true' <<<"$dump"; then
            mode="pcrlock"
        elif grep -qE '^[[:space:]]*tpm2-hash-pcrs:' <<<"$dump"; then
            mode="literal"
        fi
        literal=$(awk -F':[[:space:]]*' '/^[[:space:]]*tpm2-hash-pcrs:/ { print $2; exit }' <<<"$dump")
        # tok255.c:241 prints "tpm2-policy-hash:" CRYPT_DUMP_LINE_SEP "%s" --
        # the value is on the FOLLOWING line, so a same-line field split reads
        # the empty string after the colon and reports the hash as absent.
        # Both shapes are handled so a future same-line layout still parses.
        policy_hash=$(awk '
            /^[[:space:]]*tpm2-policy-hash:[[:space:]]*$/ { getline; gsub(/^[[:space:]]+|[[:space:]]+$/, ""); print; exit }
            /^[[:space:]]*tpm2-policy-hash:[[:space:]]*[^[:space:]]/ { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }
        ' <<<"$dump")
        while IFS= read -r tok; do
            [[ -n "$tok" ]] && entry_tokens+=("$tok")
        done < <(_tpm2_entry_token_ids "$dev")
        if [[ ${#entry_tokens[@]} -gt 0 ]]; then
            entry_json=$(printf '%s\n' "${entry_tokens[@]}" | jq -R . | jq -sc .) || entry_json='[]'
        fi
    fi

    jq -nc \
        --argjson pcrlock_policy_available "$has_policy" \
        --argjson entry_tokens "$entry_json" \
        --arg pcrlock_policy_path "$policy_path" \
        --arg enrolled_mode "$mode" \
        --arg literal_pcrs "$literal" \
        --arg policy_hash "$policy_hash" \
        --arg luks_device "$dev" \
        '{pcrlock_policy_available: $pcrlock_policy_available,
          pcrlock_policy_path: ($pcrlock_policy_path | if . == "" then null else . end),
          enrolled_mode: ($enrolled_mode | if . == "" then null else . end),
          literal_pcrs: ($literal_pcrs | if . == "" then null else . end),
          policy_hash: ($policy_hash | if . == "" then null else . end),
          entry_tokens: $entry_tokens,
          luks_device: ($luks_device | if . == "" then null else . end)}'
}

_luks_underlying() {
    # The LUKS partition under /dev/mapper/${ROOTLABEL}: cryptsetup and
    # systemd-cryptenroll need the partition, which holds the header.
    cryptsetup status "/dev/mapper/${ROOTLABEL}" 2>/dev/null | sed -n 's/^ *device: *//p' | head -1 | xargs
}

recovery_key() {
    # --stdin: the current passphrase on stdin (any key that opens the volume).
    # Enrols a systemd recovery key and wipes every OLDER recovery-type key in
    # the same call (--wipe-slot=recovery never wipes the slot it just made).
    # stdout carries one line, RECOVERY_KEY=<key>, and nothing else.
    # Measured 2026-11-19 (systemd 262.1, loop device): systemd-cryptenroll
    # prints only the key on stdout; a second run leaves the first key unable
    # to open the volume, the new one and the passphrase able to.
    # A recovery key the installer added before 2026-11-19 was a plain
    # passphrase slot (cryptsetup luksAddKey), not a recovery-type one, so it is
    # not wiped here - when it was added at all (see os-installer-config).
    [[ "${1:-}" == "--stdin" ]] || error_exit "recovery-key needs --stdin (the current passphrase on stdin)"
    IFS= read -r PASSWORD || true
    [[ -n "${PASSWORD:-}" ]] || error_exit "recovery-key --stdin: no passphrase on stdin"
    export PASSWORD
    in_chroot && error_exit "recovery-key must run on the live booted system, not inside a chroot"
    [[ -e "/dev/mapper/${ROOTLABEL}" ]] || error_exit "No LUKS mapper /dev/mapper/${ROOTLABEL} - the disk is not encrypted"
    command -v systemd-cryptenroll &>/dev/null || error_exit "systemd-cryptenroll not found"
    local dev out key
    dev=$(_luks_underlying)
    [[ -n "$dev" ]] || error_exit "Could not find the LUKS partition under /dev/mapper/${ROOTLABEL}"
    out=$(systemd-cryptenroll --recovery-key --wipe-slot=recovery "$dev" 2>/dev/null) \
        || error_exit "systemd-cryptenroll refused - is the passphrase right?"
    key=$(grep -oE '[cbdefghijklnrtuv]{8}(-[cbdefghijklnrtuv]{8}){7}' <<< "$out" | head -1)
    [[ -n "$key" ]] || error_exit "systemd-cryptenroll gave no recovery key"
    # Prove the key opens the volume before anyone is told to write it down:
    # a recovery key that does not work is worse than none (Ananta OS tests its
    # recovery key right after enrolment for the same reason).
    printf '%s' "$key" | cryptsetup open --test-passphrase "$dev" --key-file - 2>/dev/null \
        || error_exit "The new recovery key was enrolled but does not open ${dev} - do not rely on it"
    log "A new recovery key was enrolled on ${dev} and opens it; older recovery keys no longer work"
    printf 'RECOVERY_KEY=%s\n' "$key" >&3
}

luks_header_backup() {
    # The LUKS header (keyslots, cipher, UUID) to stdout, for the person to keep
    # off this disk: if the header is damaged, nothing else can open the volume.
    # It holds no plaintext key, but with it any passphrase or key that worked
    # when it was taken keeps working - so it is as sensitive as an old password.
    [[ -e "/dev/mapper/${ROOTLABEL}" ]] || error_exit "No LUKS mapper /dev/mapper/${ROOTLABEL} - the disk is not encrypted"
    local dev
    dev=$(_luks_underlying)
    [[ -n "$dev" ]] || error_exit "Could not find the LUKS partition under /dev/mapper/${ROOTLABEL}"
    # Global, not local: the EXIT trap fires after this function has returned,
    # when a local would be unbound (the lesson recorded at generate_uki's trap).
    LUKS_HEADER_TMP=$(mktemp -u /run/shani-luks-header.XXXXXXXX)   # luksHeaderBackup refuses an existing file
    trap 'rm -f "${LUKS_HEADER_TMP:-}"' EXIT
    cryptsetup luksHeaderBackup "$dev" --header-backup-file "$LUKS_HEADER_TMP" >&2 \
        || error_exit "cryptsetup could not back up the header of ${dev}"
    cat "$LUKS_HEADER_TMP" >&3
    log "Header of ${dev} written ($(stat -c %s "$LUKS_HEADER_TMP") bytes)"
}

case "${1:-}" in
    tpm2-status)
        [[ "${2:-}" == "--json" ]] || error_exit "tpm2-status currently needs --json"
        # log() writes to stdout: keep stdout for the JSON alone
        exec 3>&1 1>&2
        tpm2_status_json >&3
        ;;
    pcrlock-status)
        [[ "${2:-}" == "--json" ]] || error_exit "pcrlock-status currently needs --json"
        # log() writes to stdout: keep stdout for the JSON alone
        exec 3>&1 1>&2
        pcrlock_status_json >&3
        ;;
    configure)
        generate_uki "$TARGET_SLOT"
        log "UKI generated for ${TARGET_SLOT}"
        ;;
    enroll-mok)
        enroll_mok
        ;;
    enroll-tpm2)
        enroll_tpm2 "${@:2}"
        ;;
    cleanup-mok)
        cleanup_mok
        ;;
    cleanup-tpm2)
        cleanup_tpm2
        ;;
    remove-tpm2)
        remove_tpm2
        ;;
    recovery-key)
        # log() writes to stdout: keep stdout for the key alone
        exec 3>&1 1>&2
        recovery_key "${@:2}"
        ;;
    luks-header-backup)
        exec 3>&1 1>&2
        luks_header_backup
        ;;
    *)
        echo "Usage:"
        echo "  $0 configure <target_slot>"
        echo "  $0 enroll-mok"
        echo "  $0 enroll-tpm2"
        echo "  $0 tpm2-status --json"
        echo "  $0 pcrlock-status --json"
        echo "  $0 cleanup-mok"
        echo "  $0 cleanup-tpm2"
        echo "  $0 remove-tpm2"
        exit 1
        ;;
esac
