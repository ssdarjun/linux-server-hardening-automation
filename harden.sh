#!/usr/bin/env bash
# ==============================================================================
# Linux Server Hardening Automation - Main Orchestrator
# ==============================================================================
# Applies CIS Benchmark security controls for Ubuntu/Debian production servers.
# Usage: sudo ./harden.sh [OPTIONS]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_CONFIG="${SCRIPT_DIR}/config/hardening.conf"
MODULES_DIR="${SCRIPT_DIR}/modules"

# Defaults before CLI parsing
CUSTOM_CONFIG=""
ONLY_MODULES=""
SKIP_MODULES=""
LIST_ONLY="false"
DRY_RUN="false"
VERBOSE="false"
ALLOW_NON_ROOT="false"

# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

usage() {
    cat <<'EOF'
Usage: sudo ./harden.sh [OPTIONS]

Hardens an Ubuntu/Debian Linux server according to CIS Benchmarks.

Options:
  -n, --dry-run         Preview actions without modifying the system
  -c, --config FILE     Load custom configuration overrides from FILE
      --only LIST       Comma-separated list of modules to run (e.g., access_control,firewall)
      --skip LIST       Comma-separated list of modules to skip
  -l, --list            List discovered hardening modules and exit
  -v, --verbose         Enable verbose debug logging
      --allow-non-root  Permit running with --dry-run without root privileges (for testing)
  -h, --help            Display this help message and exit

Examples:
  sudo ./harden.sh
  sudo ./harden.sh --dry-run
  sudo ./harden.sh --only access_control,firewall
  sudo ./harden.sh --config /etc/hardening.conf --skip package_auditing
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -n|--dry-run)
                DRY_RUN="true"
                shift
                ;;
            -c|--config)
                if [[ $# -lt 2 ]]; then
                    log_error "Option $1 requires a file path argument."
                    exit 1
                fi
                CUSTOM_CONFIG="$2"
                shift 2
                ;;
            --only)
                if [[ $# -lt 2 ]]; then
                    log_error "Option $1 requires a comma-separated module list."
                    exit 1
                fi
                ONLY_MODULES="$2"
                shift 2
                ;;
            --skip)
                if [[ $# -lt 2 ]]; then
                    log_error "Option $1 requires a comma-separated module list."
                    exit 1
                fi
                SKIP_MODULES="$2"
                shift 2
                ;;
            -l|--list)
                LIST_ONLY="true"
                shift
                ;;
            -v|--verbose)
                VERBOSE="true"
                shift
                ;;
            --allow-non-root)
                ALLOW_NON_ROOT="true"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done
}

# Normalize module filename (e.g., 01_access_control.sh -> access_control)
module_name_from_path() {
    local path="$1"
    local base
    base="$(basename "${path}" .sh)"
    printf '%s\n' "${base#[0-9][0-9]_}"
}

# Return 0 if target is in comma-separated list
csv_contains() {
    local csv="$1"
    local target="$2"
    local IFS=','
    local item
    for item in ${csv}; do
        if [[ "${item}" == "${target}" ]]; then
            return 0
        fi
    done
    return 1
}

discover_modules() {
    local -a found=()
    if [[ -d "${MODULES_DIR}" ]]; then
        while IFS= read -r mod_file; do
            found+=("${mod_file}")
        done < <(find "${MODULES_DIR}" -maxdepth 1 -type f -name '[0-9][0-9]_*.sh' | sort)
    fi
    if [[ ${#found[@]} -gt 0 ]]; then
        printf '%s\n' "${found[@]}"
    fi
}

load_configuration() {
    if [[ -f "${DEFAULT_CONFIG}" ]]; then
        # shellcheck disable=SC1090
        source "${DEFAULT_CONFIG}"
        log_debug "Loaded default configuration: ${DEFAULT_CONFIG}"
    else
        log_warn "Default configuration not found: ${DEFAULT_CONFIG}"
    fi

    if [[ -n "${CUSTOM_CONFIG}" ]]; then
        if [[ ! -f "${CUSTOM_CONFIG}" ]]; then
            log_error "Custom configuration file not found: ${CUSTOM_CONFIG}"
            exit 1
        fi
        # shellcheck disable=SC1090
        source "${CUSTOM_CONFIG}"
        log_info "Loaded custom configuration: ${CUSTOM_CONFIG}"
    fi
}

should_run_module() {
    local mod_name="$1"
    if [[ -n "${ONLY_MODULES}" ]] && ! csv_contains "${ONLY_MODULES}" "${mod_name}"; then
        return 1
    fi
    if [[ -n "${SKIP_MODULES}" ]] && csv_contains "${SKIP_MODULES}" "${mod_name}"; then
        return 1
    fi
    return 0
}

main() {
    parse_args "$@"
    load_configuration

    local -a modules=()
    while IFS= read -r mod_file; do
        [[ -n "${mod_file}" ]] && modules+=("${mod_file}")
    done < <(discover_modules)

    if [[ "${LIST_ONLY}" == "true" ]]; then
        if [[ ${#modules[@]} -eq 0 ]]; then
            log_info "No hardening modules found in ${MODULES_DIR}."
            exit 0
        fi
        printf 'Available hardening modules:\n'
        local mod
        for mod in "${modules[@]}"; do
            printf '  - %s (%s)\n' "$(module_name_from_path "${mod}")" "$(basename "${mod}")"
        done
        exit 0
    fi

    log_step "Linux Server Hardening Automation (Run ID: ${HARDENING_RUN_ID})"
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_warn "DRY-RUN mode enabled: no changes will be written to the system."
    fi

    require_root
    check_os_support || log_warn "Proceeding on non-Ubuntu/Debian OS; some controls may behave differently."

    if [[ ${#modules[@]} -eq 0 ]]; then
        log_warn "No hardening modules found in ${MODULES_DIR}. Nothing to execute."
        exit 0
    fi

    local executed=0
    local skipped=0
    local mod mod_name mod_fn

    for mod in "${modules[@]}"; do
        mod_name="$(module_name_from_path "${mod}")"
        if ! should_run_module "${mod_name}"; then
            log_info "Skipping module: ${mod_name}"
            skipped=$((skipped + 1))
            continue
        fi

        log_step "Running module: ${mod_name}"
        # shellcheck disable=SC1090
        source "${mod}"
        mod_fn="harden_${mod_name}"
        if declare -F "${mod_fn}" >/dev/null 2>&1; then
            "${mod_fn}"
            log_success "Completed module: ${mod_name}"
            executed=$((executed + 1))
        else
            log_error "Module ${mod} does not define entrypoint function '${mod_fn}'."
            exit 1
        fi
    done

    log_step "Hardening Summary"
    log_success "Modules executed: ${executed} | Modules skipped: ${skipped}"
    if [[ "${DRY_RUN}" == "false" && -d "${HARDENING_BACKUP_DIR}/${HARDENING_RUN_ID}" ]]; then
        log_info "Configuration backups stored in: ${HARDENING_BACKUP_DIR}/${HARDENING_RUN_ID}"
    fi
}

main "$@"
