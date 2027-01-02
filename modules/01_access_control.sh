#!/usr/bin/env bash
# ==============================================================================
# Module 01: Access Control & SSH Hardening (CIS Benchmarks 5.2, 5.3, 5.4, 1.7)
# ==============================================================================
# - Disables SSH root login and enforces SSH key-only authentication
# - Hardens SSH daemon cryptographic & session parameters with sshd -t validation
# - Configures authorized-use warning banners (/etc/issue, /etc/issue.net)
# - Enforces restrictive default shell umask and su group restriction

_has_authorized_ssh_keys() {
    local search_root="${1:-/}"
    local key_pattern='^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]+'
    local key_file

    local -a candidates=("${search_root%/}/root/.ssh/authorized_keys")
    local home_dir
    if [[ -d "${search_root%/}/home" ]]; then
        for home_dir in "${search_root%/}/home"/*; do
            [[ -d "${home_dir}" ]] && candidates+=("${home_dir}/.ssh/authorized_keys")
        done
    fi

    for key_file in "${candidates[@]}"; do
        if [[ -f "${key_file}" ]] && grep -Eq "${key_pattern}" "${key_file}" 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

render_sshd_hardening_config() {
    cat <<EOF
# Managed by Linux Server Hardening Automation (CIS Benchmark 5.2)
# Do not edit manually; update config/hardening.conf and re-run harden.sh.

Port ${SSH_PORT:-22}
Protocol 2

# Authentication & Access Control
PermitRootLogin ${SSH_PERMIT_ROOT_LOGIN:-no}
PubkeyAuthentication ${SSH_PUBKEY_AUTHENTICATION:-yes}
PasswordAuthentication ${SSH_PASSWORD_AUTHENTICATION:-no}
PermitEmptyPasswords no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
HostbasedAuthentication no
IgnoreRhosts yes
UsePAM yes

# Session & Brute-Force Limits
MaxAuthTries ${SSH_MAX_AUTH_TRIES:-4}
MaxSessions ${SSH_MAX_SESSIONS:-10}
LoginGraceTime ${SSH_LOGIN_GRACE_TIME:-60}
ClientAliveInterval ${SSH_CLIENT_ALIVE_INTERVAL:-300}
ClientAliveCountMax ${SSH_CLIENT_ALIVE_COUNT_MAX:-2}

# Surface Reduction
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitUserEnvironment no
PermitTunnel no
DisableForwarding yes

# Logging & Legal Banner
LogLevel ${SSH_LOG_LEVEL:-VERBOSE}
Banner /etc/issue.net

# Strong CIS-Aligned Cryptography
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
EOF

    if [[ -n "${SSH_ALLOW_USERS:-}" ]]; then
        printf '\nAllowUsers %s\n' "${SSH_ALLOW_USERS}"
    fi
    if [[ -n "${SSH_ALLOW_GROUPS:-}" ]]; then
        printf '\nAllowGroups %s\n' "${SSH_ALLOW_GROUPS}"
    fi
}

render_login_banner() {
    cat <<'EOF'
***************************************************************************
                            AUTHORIZED ACCESS ONLY
This system is restricted to authorized users for legitimate business use.
All activities are monitored and logged. Unauthorized access is prohibited.
***************************************************************************
EOF
}

_reload_sshd_service() {
    local svc=""
    if service_exists "ssh"; then
        svc="ssh"
    elif service_exists "sshd"; then
        svc="sshd"
    fi

    if [[ -n "${svc}" ]]; then
        run_cmd systemctl reload-or-restart "${svc}"
        log_success "Reloaded OpenSSH service (${svc})."
    else
        log_warn "Neither 'ssh' nor 'sshd' systemd service was found; skipping service reload."
    fi
}

_configure_ssh_hardening() {
    local sshd_main="${SSHD_MAIN_CONFIG:-/etc/ssh/sshd_config}"
    local sshd_dropin_dir="${SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d}"
    local sshd_dropin="${sshd_dropin_dir}/99-cis-hardening.conf"

    if [[ "${SSH_PASSWORD_AUTHENTICATION:-no}" == "no" && "${SSH_REQUIRE_AUTHORIZED_KEY:-true}" == "true" ]]; then
        if ! _has_authorized_ssh_keys "/"; then
            if [[ "${DRY_RUN}" == "true" ]]; then
                log_warn "[DRY-RUN] No SSH public keys detected in /root or /home/*/.ssh/authorized_keys. Add an SSH key before running without --dry-run."
            else
                log_error "Refusing to disable PasswordAuthentication: no authorized SSH public keys found in /root or /home/*/.ssh/authorized_keys."
                log_error "Install an SSH key first or set SSH_REQUIRE_AUTHORIZED_KEY=\"false\" in config/hardening.conf."
                return 1
            fi
        fi
    fi

    log_info "Configuring CIS-hardened SSH drop-in: ${sshd_dropin}"
    if [[ -f "${sshd_main}" ]] && ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "${sshd_main}"; then
        ensure_line_in_file "${sshd_main}" '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' 'Include /etc/ssh/sshd_config.d/*.conf'
    fi

    local prev_dropin_backup=""
    if [[ "${DRY_RUN}" == "false" && -f "${sshd_dropin}" ]]; then
        prev_dropin_backup="$(mktemp)"
        cp -a "${sshd_dropin}" "${prev_dropin_backup}"
    fi

    render_sshd_hardening_config | write_managed_file "${sshd_dropin}" 0600

    if [[ -f "${sshd_main}" ]]; then
        run_cmd chmod 0600 "${sshd_main}"
        run_cmd chown root:root "${sshd_main}"
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] Would validate SSH config with 'sshd -t' and reload ssh service."
        return 0
    fi

    if command -v sshd >/dev/null 2>&1; then
        # Ensure privilege separation directory exists before sshd -t
        mkdir -p /run/sshd
        if ! sshd -t; then
            log_error "sshd configuration validation failed! Rolling back ${sshd_dropin}."
            if [[ -n "${prev_dropin_backup}" && -f "${prev_dropin_backup}" ]]; then
                mv "${prev_dropin_backup}" "${sshd_dropin}"
            else
                rm -f "${sshd_dropin}"
            fi
            return 1
        fi
        log_success "Validated SSH configuration with 'sshd -t'."
    else
        log_warn "'sshd' binary not found; skipped syntax validation."
    fi

    [[ -n "${prev_dropin_backup}" ]] && rm -f "${prev_dropin_backup}"
    _reload_sshd_service
}

_configure_login_banners() {
    log_info "Configuring login warning banners (/etc/issue and /etc/issue.net)"
    render_login_banner | write_managed_file "/etc/issue" 0644
    render_login_banner | write_managed_file "/etc/issue.net" 0644
}

_configure_shell_umask() {
    local umask_val="${DEFAULT_UMASK:-027}"
    log_info "Setting default shell umask to ${umask_val} (/etc/profile.d/99-cis-umask.sh)"
    write_managed_file "/etc/profile.d/99-cis-umask.sh" 0644 <<EOF
# Managed by Linux Server Hardening Automation (CIS Benchmark 5.4.4)
umask ${umask_val}
EOF
}

_configure_su_restriction() {
    if [[ "${RESTRICT_SU_TO_GROUP:-true}" != "true" ]]; then
        log_info "Skipping su group restriction (RESTRICT_SU_TO_GROUP=${RESTRICT_SU_TO_GROUP})."
        return 0
    fi

    local pam_su="/etc/pam.d/su"
    local group_name="${SU_ALLOWED_GROUP:-sudo}"
    if [[ ! -f "${pam_su}" && "${DRY_RUN}" == "false" ]]; then
        log_warn "${pam_su} not found; skipping su restriction."
        return 0
    fi

    log_info "Restricting 'su' access to members of group '${group_name}' (${pam_su})"
    ensure_line_in_file \
        "${pam_su}" \
        '^[#[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' \
        "auth required pam_wheel.so use_uid group=${group_name}"
}

harden_access_control() {
    _configure_ssh_hardening
    _configure_login_banners
    _configure_shell_umask
    _configure_su_restriction
}
