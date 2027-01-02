#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
    TEST_TMPDIR="$(mktemp -d)"
}

teardown() {
    rm -rf "${TEST_TMPDIR}"
}

@test "harden.sh --list discovers intrusion_prevention module" {
    run bash "${REPO_ROOT}/harden.sh" --list
    [ "$status" -eq 0 ]
    [[ "$output" == *"intrusion_prevention"* ]]
}

@test "render_fail2ban_jail_local renders UFW banaction and incremental bans" {
    run bash -c "
        source '${REPO_ROOT}/config/hardening.conf'
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/03_intrusion_prevention.sh'
        render_fail2ban_jail_local
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *"[DEFAULT]"* ]]
    [[ "$output" == *"banaction = ufw"* ]]
    [[ "$output" == *"backend = systemd"* ]]
    [[ "$output" == *"bantime.increment = true"* ]]
    [[ "$output" == *"ignoreip = 127.0.0.1/8 ::1"* ]]
}

@test "render_fail2ban_sshd_jail propagates custom SSH_PORT and aggressive mode" {
    run bash -c "
        source '${REPO_ROOT}/config/hardening.conf'
        SSH_PORT=2222
        FAIL2BAN_SSHD_MAXRETRY=4
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/03_intrusion_prevention.sh'
        render_fail2ban_sshd_jail
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *"[sshd]"* ]]
    [[ "$output" == *"enabled = true"* ]]
    [[ "$output" == *"port = 2222"* ]]
    [[ "$output" == *"mode = aggressive"* ]]
    [[ "$output" == *"maxretry = 4"* ]]
}

@test "harden.sh --dry-run --allow-non-root --only intrusion_prevention succeeds" {
    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root --only intrusion_prevention
    [ "$status" -eq 0 ]
    [[ "$output" == *"Running module: intrusion_prevention"* ]]
    [[ "$output" == *"/etc/fail2ban/jail.local"* ]]
    [[ "$output" == *"/etc/fail2ban/jail.d/sshd.local"* ]]
    [[ "$output" == *"Completed module: intrusion_prevention"* ]]
}
