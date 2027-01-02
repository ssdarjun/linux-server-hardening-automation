#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
    TEST_TMPDIR="$(mktemp -d)"
}

teardown() {
    rm -rf "${TEST_TMPDIR}"
}

@test "harden.sh --list discovers access_control module" {
    run bash "${REPO_ROOT}/harden.sh" --list
    [ "$status" -eq 0 ]
    [[ "$output" == *"access_control"* ]]
}

@test "render_sshd_hardening_config enforces CIS SSH controls" {
    run bash -c "
        source '${REPO_ROOT}/config/hardening.conf'
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/01_access_control.sh'
        render_sshd_hardening_config
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *"PermitRootLogin no"* ]]
    [[ "$output" == *"PasswordAuthentication no"* ]]
    [[ "$output" == *"PubkeyAuthentication yes"* ]]
    [[ "$output" == *"PermitEmptyPasswords no"* ]]
    [[ "$output" == *"X11Forwarding no"* ]]
    [[ "$output" == *"MaxAuthTries 4"* ]]
    [[ "$output" == *"Banner /etc/issue.net"* ]]
}

@test "render_sshd_hardening_config includes custom port, AllowUsers, and AllowGroups when set" {
    run bash -c "
        source '${REPO_ROOT}/config/hardening.conf'
        SSH_PORT=2222
        SSH_ALLOW_USERS='deploy admin'
        SSH_ALLOW_GROUPS='sudo sshusers'
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/01_access_control.sh'
        render_sshd_hardening_config
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *"Port 2222"* ]]
    [[ "$output" == *"AllowUsers deploy admin"* ]]
    [[ "$output" == *"AllowGroups sudo sshusers"* ]]
}

@test "_has_authorized_ssh_keys detects valid SSH public keys and rejects empty dirs" {
    mkdir -p "${TEST_TMPDIR}/empty/root/.ssh"
    run bash -c "
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/01_access_control.sh'
        _has_authorized_ssh_keys '${TEST_TMPDIR}/empty'
    "
    [ "$status" -ne 0 ]

    mkdir -p "${TEST_TMPDIR}/withkey/home/ubuntu/.ssh"
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ubuntu@host\n' > "${TEST_TMPDIR}/withkey/home/ubuntu/.ssh/authorized_keys"
    run bash -c "
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/01_access_control.sh'
        _has_authorized_ssh_keys '${TEST_TMPDIR}/withkey'
    "
    [ "$status" -eq 0 ]
}

@test "harden.sh --dry-run --allow-non-root --only access_control succeeds" {
    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root --only access_control
    [ "$status" -eq 0 ]
    [[ "$output" == *"Running module: access_control"* ]]
    [[ "$output" == *"99-cis-hardening.conf"* ]]
    [[ "$output" == *"Completed module: access_control"* ]]
}
