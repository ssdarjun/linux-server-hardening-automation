#!/usr/bin/env bash
# ==============================================================================
# Module 04: Package Auditing & Unattended Security Updates (CIS 1.9, 2.2, 2.3)
# ==============================================================================
# - Installs and configures unattended-upgrades for automated security patching
# - Purges unnecessary/insecure legacy packages (telnet, rsh, nis, tftp, etc.)
# - Stops, disables, and masks unnecessary legacy services if installed
# - Cleans orphaned packages and summarizes package audit state

render_auto_upgrades_config() {
    local autoclean_days="${UNATTENDED_UPGRADES_AUTOCLEAN_DAYS:-7}"
    cat <<EOF
// Managed by Linux Server Hardening Automation (CIS Benchmark 1.9)
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "${autoclean_days}";
APT::Periodic::Unattended-Upgrade "1";
EOF
}

render_unattended_upgrades_config() {
    local auto_reboot="${UNATTENDED_UPGRADES_AUTO_REBOOT:-false}"
    local reboot_time="${UNATTENDED_UPGRADES_REBOOT_TIME:-03:00}"
    local remove_unused_deps="${UNATTENDED_UPGRADES_REMOVE_UNUSED_DEPS:-true}"
    local remove_unused_kernels="${UNATTENDED_UPGRADES_REMOVE_UNUSED_KERNELS:-true}"
    local mail_addr="${UNATTENDED_UPGRADES_MAIL:-}"

    cat <<EOF
// Managed by Linux Server Hardening Automation (CIS Benchmark 1.9)
Unattended-Upgrade::Allowed-Origins {
    "\${distro_id}:\${distro_codename}";
    "\${distro_id}:\${distro_codename}-security";
    "\${distro_id}ESMApps:\${distro_codename}-apps-security";
    "\${distro_id}ESM:\${distro_codename}-infra-security";
};

Unattended-Upgrade::Package-Blacklist {
};

Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "${remove_unused_kernels}";
Unattended-Upgrade::Remove-New-Unused-Dependencies "${remove_unused_deps}";
Unattended-Upgrade::Remove-Unused-Dependencies "${remove_unused_deps}";
Unattended-Upgrade::Automatic-Reboot "${auto_reboot}";
Unattended-Upgrade::Automatic-Reboot-Time "${reboot_time}";
Unattended-Upgrade::SyslogEnable "true";
EOF

    if [[ -n "${mail_addr}" ]]; then
        cat <<EOF
Unattended-Upgrade::Mail "${mail_addr}";
Unattended-Upgrade::MailReport "only-on-error";
EOF
    fi
}

_configure_unattended_upgrades() {
    local -a required_pkgs=("unattended-upgrades" "apt-listchanges" "update-notifier-common")
    local -a missing_pkgs=()
    local pkg

    for pkg in "${required_pkgs[@]}"; do
        if ! is_package_installed "${pkg}"; then
            missing_pkgs+=("${pkg}")
        fi
    done

    if [[ ${#missing_pkgs[@]} -gt 0 ]]; then
        log_info "Installing unattended security update packages: ${missing_pkgs[*]}"
        apt_update_once
        run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing_pkgs[@]}"
    else
        log_info "Unattended security update packages are already installed."
    fi

    log_info "Configuring /etc/apt/apt.conf.d/20auto-upgrades"
    render_auto_upgrades_config | write_managed_file "/etc/apt/apt.conf.d/20auto-upgrades" 0644

    log_info "Configuring /etc/apt/apt.conf.d/50unattended-upgrades"
    render_unattended_upgrades_config | write_managed_file "/etc/apt/apt.conf.d/50unattended-upgrades" 0644

    local timer
    for timer in apt-daily.timer apt-daily-upgrade.timer; do
        if service_exists "${timer}"; then
            run_cmd systemctl enable --now "${timer}"
        fi
    done
}

_remove_legacy_packages() {
    local -a found_legacy=()
    local pkg

    for pkg in ${LEGACY_PACKAGES_REMOVE:-}; do
        if is_package_installed "${pkg}"; then
            found_legacy+=("${pkg}")
        fi
    done

    if [[ ${#found_legacy[@]} -gt 0 ]]; then
        log_info "Purging insecure/legacy packages: ${found_legacy[*]}"
        run_cmd env DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq "${found_legacy[@]}"
    else
        log_info "No insecure/legacy packages from audit list are installed."
    fi
}

_disable_legacy_services() {
    local svc
    local disabled_count=0

    for svc in ${LEGACY_SERVICES_DISABLE:-}; do
        if service_exists "${svc}"; then
            log_info "Disabling and masking unnecessary service: ${svc}"
            run_cmd systemctl stop "${svc}" || true
            run_cmd systemctl disable "${svc}" || true
            run_cmd systemctl mask "${svc}" || true
            disabled_count=$((disabled_count + 1))
        fi
    done

    if [[ "${disabled_count}" -eq 0 ]]; then
        log_info "No unnecessary legacy services from audit list were present."
    fi
}

_cleanup_and_audit_packages() {
    log_info "Removing unused dependencies and cleaning APT cache"
    run_cmd env DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y -qq
    run_cmd env DEBIAN_FRONTEND=noninteractive apt-get autoclean -y -qq

    if command -v apt-mark >/dev/null 2>&1; then
        local held_pkgs
        held_pkgs="$(apt-mark showhold 2>/dev/null || true)"
        if [[ -n "${held_pkgs}" ]]; then
            log_warn "Held APT packages detected (may block security updates): ${held_pkgs//$'\n'/, }"
        else
            log_info "Package audit: no held APT packages detected."
        fi
    fi
}

harden_package_auditing() {
    _configure_unattended_upgrades
    _remove_legacy_packages
    _disable_legacy_services
    _cleanup_and_audit_packages
}
