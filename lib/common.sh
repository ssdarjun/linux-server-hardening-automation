#!/usr/bin/env bash
# ==============================================================================
# Shared utilities for Linux Server Hardening Automation
# ==============================================================================

# Prevent double-sourcing
if [[ -n "${_HARDENING_COMMON_LOADED:-}" ]]; then
    return 0
fi
readonly _HARDENING_COMMON_LOADED=1

# Runtime flags (defaults; may be overridden by harden.sh)
DRY_RUN="${DRY_RUN:-false}"
VERBOSE="${VERBOSE:-false}"
ALLOW_NON_ROOT="${ALLOW_NON_ROOT:-false}"
HARDENING_LOG_FILE="${HARDENING_LOG_FILE:-/var/log/server-hardening.log}"
HARDENING_BACKUP_DIR="${HARDENING_BACKUP_DIR:-/var/backups/server-hardening}"
HARDENING_RUN_ID="${HARDENING_RUN_ID:-$(date +%Y%m%d-%H%M%S)}"

# ANSI colors (disabled when stdout is not a TTY)
if [[ -t 1 ]]; then
    readonly _CLR_RESET='\033[0m'
    readonly _CLR_BLUE='\033[0;34m'
    readonly _CLR_GREEN='\033[0;32m'
    readonly _CLR_YELLOW='\033[1;33m'
    readonly _CLR_RED='\033[0;31m'
    readonly _CLR_CYAN='\033[0;36m'
    readonly _CLR_BOLD='\033[1m'
else
    readonly _CLR_RESET=''
    readonly _CLR_BLUE=''
    readonly _CLR_GREEN=''
    readonly _CLR_YELLOW=''
    readonly _CLR_RED=''
    readonly _CLR_CYAN=''
    readonly _CLR_BOLD=''
fi

_write_log_file() {
    local level="$1"
    local message="$2"
    local ts
    ts="$(date '+%Y-%m-%d %H:%M:%S')"

    if [[ -n "${HARDENING_LOG_FILE:-}" ]]; then
        local log_dir
        log_dir="$(dirname "${HARDENING_LOG_FILE}")"
        if [[ -d "${log_dir}" && -w "${log_dir}" ]] || [[ -w "${HARDENING_LOG_FILE}" ]]; then
            printf '%s [%s] %s\n' "${ts}" "${level}" "${message}" >> "${HARDENING_LOG_FILE}" 2>/dev/null || true
        fi
    fi
}

log_info() {
    local msg="$*"
    printf '%b[INFO]%b  %s\n' "${_CLR_BLUE}" "${_CLR_RESET}" "${msg}"
    _write_log_file "INFO" "${msg}"
}

log_success() {
    local msg="$*"
    printf '%b[OK]%b    %s\n' "${_CLR_GREEN}" "${_CLR_RESET}" "${msg}"
    _write_log_file "OK" "${msg}"
}

log_warn() {
    local msg="$*"
    printf '%b[WARN]%b  %s\n' "${_CLR_YELLOW}" "${_CLR_RESET}" "${msg}" >&2
    _write_log_file "WARN" "${msg}"
}

log_error() {
    local msg="$*"
    printf '%b[ERROR]%b %s\n' "${_CLR_RED}" "${_CLR_RESET}" "${msg}" >&2
    _write_log_file "ERROR" "${msg}"
}

log_step() {
    local msg="$*"
    printf '\n%b%b==> %s%b\n' "${_CLR_BOLD}" "${_CLR_CYAN}" "${msg}" "${_CLR_RESET}"
    _write_log_file "STEP" "${msg}"
}

log_debug() {
    if [[ "${VERBOSE}" == "true" ]]; then
        local msg="$*"
        printf '[DEBUG] %s\n' "${msg}"
        _write_log_file "DEBUG" "${msg}"
    fi
}

# Execute a command or log it when DRY_RUN=true
run_cmd() {
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] $*"
        return 0
    fi
    log_debug "Executing: $*"
    "$@"
}

# Verify administrative privileges
require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        if [[ "${DRY_RUN}" == "true" && "${ALLOW_NON_ROOT}" == "true" ]]; then
            log_warn "Running in dry-run mode without root privileges (--allow-non-root)."
            return 0
        fi
        log_error "This script must be run as root (e.g., sudo ./harden.sh)."
        return 1
    fi
    return 0
}

# Check supported Linux distribution (Ubuntu / Debian)
# shellcheck disable=SC2120
check_os_support() {
    local os_release_file="${1:-/etc/os-release}"
    if [[ ! -f "${os_release_file}" ]]; then
        log_warn "Cannot determine OS distribution (${os_release_file} missing)."
        return 1
    fi

    local os_id=""
    local os_id_like=""
    local os_pretty=""
    # shellcheck disable=SC1090
    source "${os_release_file}"
    os_id="${ID:-}"
    os_id_like="${ID_LIKE:-}"
    os_pretty="${PRETTY_NAME:-${os_id}}"

    case "${os_id}" in
        ubuntu|debian)
            log_info "Detected supported OS: ${os_pretty}"
            return 0
            ;;
        *)
            if [[ "${os_id_like}" == *ubuntu* || "${os_id_like}" == *debian* ]]; then
                log_info "Detected Debian/Ubuntu-compatible OS: ${os_pretty}"
                return 0
            fi
            log_warn "Unsupported OS detected: ${os_pretty}. This toolkit targets Ubuntu/Debian servers."
            return 1
            ;;
    esac
}

# Create a timestamped backup of a file before modifying it
backup_file() {
    local src_file="$1"
    if [[ ! -f "${src_file}" ]]; then
        log_debug "Skipping backup (file does not exist): ${src_file}"
        return 0
    fi

    local run_backup_dir="${HARDENING_BACKUP_DIR}/${HARDENING_RUN_ID}"
    local rel_path="${src_file#/}"
    local dest_file="${run_backup_dir}/${rel_path}"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] Backup ${src_file} -> ${dest_file}"
        return 0
    fi

    mkdir -p "$(dirname "${dest_file}")"
    cp -a "${src_file}" "${dest_file}"
    log_debug "Backed up ${src_file} -> ${dest_file}"
}

# Write content from stdin to a destination file safely with mode and backup
write_managed_file() {
    local dest_file="$1"
    local mode="${2:-0644}"
    local content
    content="$(cat)"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] Write managed file ${dest_file} (mode ${mode})"
        return 0
    fi

    backup_file "${dest_file}"
    mkdir -p "$(dirname "${dest_file}")"
    printf '%s\n' "${content}" > "${dest_file}"
    chmod "${mode}" "${dest_file}"
    log_debug "Wrote ${dest_file} (mode ${mode})"
}

# Idempotently ensure a key/value or line exists in a file
ensure_line_in_file() {
    local file="$1"
    local pattern="$2"
    local line="$3"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] Ensure line '${line}' in ${file}"
        return 0
    fi

    backup_file "${file}"
    mkdir -p "$(dirname "${file}")"
    touch "${file}"

    if grep -Eq "${pattern}" "${file}"; then
        local tmp_file
        tmp_file="$(mktemp)"
        awk -v pat="${pattern}" -v repl="${line}" '
            $0 ~ pat && !done { print repl; done = 1; next }
            { print }
        ' "${file}" > "${tmp_file}"
        cat "${tmp_file}" > "${file}"
        rm -f "${tmp_file}"
    else
        printf '%s\n' "${line}" >> "${file}"
    fi
}

# Check whether an APT package is currently installed
is_package_installed() {
    local pkg="$1"
    dpkg-query -W -f='${Status}' "${pkg}" 2>/dev/null | grep -q "install ok installed"
}

# Check whether a systemd unit exists on the system
service_exists() {
    local svc="$1"
    if ! command -v systemctl >/dev/null 2>&1; then
        return 1
    fi
    systemctl list-unit-files --no-pager 2>/dev/null | awk '{print $1}' | grep -Eq "^${svc}(\.service)?$"
}

# Refresh apt cache once per run
_APT_UPDATED="${_APT_UPDATED:-false}"
apt_update_once() {
    if [[ "${_APT_UPDATED}" == "true" ]]; then
        return 0
    fi
    run_cmd env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    _APT_UPDATED="true"
}
