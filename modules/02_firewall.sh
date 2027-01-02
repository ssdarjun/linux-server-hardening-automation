#!/usr/bin/env bash
# ==============================================================================
# Module 02: Firewall Management with UFW (CIS Benchmark 3.5.1)
# ==============================================================================
# - Installs and configures UFW with default deny incoming / allow outgoing
# - Configures CIS loopback traffic rules
# - Explicitly whitelists SSH (with optional rate-limiting) before enabling UFW
# - Whitelists configured TCP/UDP service ports and enables firewall logging

_validate_port_spec() {
    local port_spec="$1"
    if [[ "${port_spec}" =~ ^[0-9]+$ ]]; then
        if (( port_spec >= 1 && port_spec <= 65535 )); then
            return 0
        fi
    elif [[ "${port_spec}" =~ ^([0-9]+):([0-9]+)$ ]]; then
        local start_port="${BASH_REMATCH[1]}"
        local end_port="${BASH_REMATCH[2]}"
        if (( start_port >= 1 && end_port <= 65535 && start_port < end_port )); then
            return 0
        fi
    fi
    return 1
}

_install_ufw() {
    if is_package_installed "ufw"; then
        log_info "UFW is already installed."
        return 0
    fi
    log_info "Installing UFW firewall package..."
    apt_update_once
    run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw
}

_configure_ufw_defaults() {
    local ipv6_val="${UFW_ENABLE_IPV6:-yes}"
    local ufw_default_file="/etc/default/ufw"

    if [[ -f "${ufw_default_file}" || "${DRY_RUN}" == "true" ]]; then
        log_info "Setting IPV6=${ipv6_val} in ${ufw_default_file}"
        ensure_line_in_file "${ufw_default_file}" '^IPV6=' "IPV6=${ipv6_val}"
    fi

    log_info "Applying CIS default UFW policies (deny incoming, allow outgoing, deny routed)"
    run_cmd ufw default deny incoming
    run_cmd ufw default allow outgoing
    run_cmd ufw default deny routed
}

_configure_ufw_loopback() {
    log_info "Configuring CIS loopback firewall rules (CIS 3.5.1.4)"
    run_cmd ufw allow in on lo comment "Allow loopback incoming"
    run_cmd ufw allow out on lo comment "Allow loopback outgoing"
    run_cmd ufw deny in from 127.0.0.0/8 comment "Deny IPv4 loopback spoofing"
    if [[ "${UFW_ENABLE_IPV6:-yes}" == "yes" ]]; then
        run_cmd ufw deny in from ::1 comment "Deny IPv6 loopback spoofing"
    fi
}

_configure_ufw_ports() {
    local ssh_port="${SSH_PORT:-22}"
    if ! _validate_port_spec "${ssh_port}"; then
        log_error "Invalid SSH_PORT configured: '${ssh_port}'"
        return 1
    fi

    # Always allow/limit SSH BEFORE enabling UFW to prevent remote lockout
    if [[ "${UFW_RATE_LIMIT_SSH:-true}" == "true" ]]; then
        log_info "Rate-limiting SSH on port ${ssh_port}/tcp"
        run_cmd ufw limit "${ssh_port}/tcp" comment "SSH rate-limited"
    else
        log_info "Allowing SSH on port ${ssh_port}/tcp"
        run_cmd ufw allow "${ssh_port}/tcp" comment "SSH"
    fi

    local port
    for port in ${UFW_ALLOWED_TCP_PORTS:-}; do
        if ! _validate_port_spec "${port}"; then
            log_error "Invalid TCP port in UFW_ALLOWED_TCP_PORTS: '${port}'"
            return 1
        fi
        log_info "Whitelisting TCP port ${port}"
        run_cmd ufw allow "${port}/tcp" comment "Allowed TCP ${port}"
    done

    for port in ${UFW_ALLOWED_UDP_PORTS:-}; do
        if ! _validate_port_spec "${port}"; then
            log_error "Invalid UDP port in UFW_ALLOWED_UDP_PORTS: '${port}'"
            return 1
        fi
        log_info "Whitelisting UDP port ${port}"
        run_cmd ufw allow "${port}/udp" comment "Allowed UDP ${port}"
    done
}

_enable_ufw_firewall() {
    local log_level="${UFW_LOGGING_LEVEL:-low}"
    log_info "Setting UFW logging level to '${log_level}'"
    run_cmd ufw logging "${log_level}"

    log_info "Enabling UFW firewall"
    run_cmd ufw --force enable

    if service_exists "ufw"; then
        run_cmd systemctl enable ufw
    fi

    if [[ "${DRY_RUN}" == "false" ]] && command -v ufw >/dev/null 2>&1; then
        log_info "Current UFW status:"
        ufw status verbose || true
    fi
}

harden_firewall() {
    _install_ufw
    _configure_ufw_defaults
    _configure_ufw_loopback
    _configure_ufw_ports
    _enable_ufw_firewall
}
