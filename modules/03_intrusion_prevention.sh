#!/usr/bin/env bash
# ==============================================================================
# Module 03: Intrusion Prevention with Fail2ban
# ==============================================================================
# - Installs fail2ban and python3-systemd (journald backend support)
# - Configures /etc/fail2ban/jail.local with progressive ban escalation & UFW action
# - Enables hardened [sshd] jail in /etc/fail2ban/jail.d/sshd.local
# - Validates configuration via fail2ban-client -t and enables the service

_install_fail2ban() {
    local -a pkgs_to_install=()
    if ! is_package_installed "fail2ban"; then
        pkgs_to_install+=("fail2ban")
    fi
    if [[ "${FAIL2BAN_BACKEND:-systemd}" == "systemd" ]] && ! is_package_installed "python3-systemd"; then
        pkgs_to_install+=("python3-systemd")
    fi

    if [[ ${#pkgs_to_install[@]} -eq 0 ]]; then
        log_info "Fail2ban packages are already installed."
        return 0
    fi

    log_info "Installing Fail2ban packages: ${pkgs_to_install[*]}"
    apt_update_once
    run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs_to_install[@]}"
}

render_fail2ban_jail_local() {
    cat <<EOF
# Managed by Linux Server Hardening Automation
# Do not edit manually; update config/hardening.conf and re-run harden.sh.

[DEFAULT]
ignoreip = ${FAIL2BAN_IGNORE_IP:-127.0.0.1/8 ::1}
bantime = ${FAIL2BAN_BANTIME:-1h}
findtime = ${FAIL2BAN_FINDTIME:-10m}
maxretry = ${FAIL2BAN_MAXRETRY:-5}

# Progressive ban escalation for repeat offenders
bantime.increment = ${FAIL2BAN_BANTIME_INCREMENT:-true}
bantime.factor = ${FAIL2BAN_BANTIME_FACTOR:-2}
bantime.maxtime = ${FAIL2BAN_BANTIME_MAXTIME:-24h}

# Firewall and log backend integration
banaction = ${FAIL2BAN_BANACTION:-ufw}
banaction_allports = ${FAIL2BAN_BANACTION:-ufw}
backend = ${FAIL2BAN_BACKEND:-systemd}
EOF
}

render_fail2ban_sshd_jail() {
    cat <<EOF
# Managed by Linux Server Hardening Automation
# Dedicated SSH brute-force protection jail

[sshd]
enabled = true
port = ${SSH_PORT:-22}
filter = sshd
mode = ${FAIL2BAN_SSHD_MODE:-aggressive}
backend = ${FAIL2BAN_BACKEND:-systemd}
maxretry = ${FAIL2BAN_SSHD_MAXRETRY:-3}
findtime = ${FAIL2BAN_FINDTIME:-10m}
bantime = ${FAIL2BAN_BANTIME:-1h}
EOF
}

_configure_fail2ban() {
    local jail_local="${FAIL2BAN_JAIL_LOCAL:-/etc/fail2ban/jail.local}"
    local sshd_jail="${FAIL2BAN_SSHD_JAIL:-/etc/fail2ban/jail.d/sshd.local}"

    log_info "Writing Fail2ban defaults to ${jail_local}"
    render_fail2ban_jail_local | write_managed_file "${jail_local}" 0644

    log_info "Writing Fail2ban SSH jail to ${sshd_jail}"
    render_fail2ban_sshd_jail | write_managed_file "${sshd_jail}" 0644
}

_enable_fail2ban_service() {
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] Would validate Fail2ban config ('fail2ban-client -t') and enable/restart fail2ban service."
        return 0
    fi

    if command -v fail2ban-client >/dev/null 2>&1; then
        if ! fail2ban-client -t; then
            log_error "Fail2ban configuration validation failed ('fail2ban-client -t')."
            return 1
        fi
        log_success "Validated Fail2ban configuration."
    fi

    if service_exists "fail2ban"; then
        run_cmd systemctl enable fail2ban
        run_cmd systemctl restart fail2ban
        log_success "Enabled and restarted fail2ban service."
    else
        log_warn "fail2ban systemd service not found; skipping service restart."
    fi

    if command -v fail2ban-client >/dev/null 2>&1; then
        fail2ban-client status sshd || true
    fi
}

harden_intrusion_prevention() {
    _install_fail2ban
    _configure_fail2ban
    _enable_fail2ban_service
}
