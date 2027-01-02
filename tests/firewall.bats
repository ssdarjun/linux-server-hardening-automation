#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
    TEST_TMPDIR="$(mktemp -d)"
}

teardown() {
    rm -rf "${TEST_TMPDIR}"
}

@test "harden.sh --list discovers firewall module" {
    run bash "${REPO_ROOT}/harden.sh" --list
    [ "$status" -eq 0 ]
    [[ "$output" == *"firewall"* ]]
}

@test "_validate_port_spec accepts valid ports and port ranges and rejects invalid specs" {
    run bash -c "
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/02_firewall.sh'
        _validate_port_spec 22 &&
        _validate_port_spec 443 &&
        _validate_port_spec 65535 &&
        _validate_port_spec 8000:8100
    "
    [ "$status" -eq 0 ]

    run bash -c "
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/02_firewall.sh'
        ! _validate_port_spec 0 &&
        ! _validate_port_spec 70000 &&
        ! _validate_port_spec 9000:8000 &&
        ! _validate_port_spec 'abc'
    "
    [ "$status" -eq 0 ]
}

@test "harden.sh --dry-run --allow-non-root --only firewall applies default deny and SSH rule before enable" {
    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root --only firewall
    [ "$status" -eq 0 ]
    [[ "$output" == *"ufw default deny incoming"* ]]
    [[ "$output" == *"ufw default allow outgoing"* ]]
    [[ "$output" == *"ufw limit 22/tcp"* ]]
    [[ "$output" == *"ufw allow 80/tcp"* ]]
    [[ "$output" == *"ufw allow 443/tcp"* ]]
    [[ "$output" == *"ufw --force enable"* ]]

    # Verify SSH rule appears before ufw --force enable
    local ssh_line enable_line
    ssh_line="$(printf '%s\n' "$output" | grep -n "ufw limit 22/tcp" | head -n1 | cut -d: -f1)"
    enable_line="$(printf '%s\n' "$output" | grep -n "ufw --force enable" | head -n1 | cut -d: -f1)"
    [ "$ssh_line" -lt "$enable_line" ]
}

@test "firewall module respects custom SSH_PORT and UFW_ALLOWED_UDP_PORTS via --config" {
    local custom_conf="${TEST_TMPDIR}/custom.conf"
    cat <<'EOF' > "${custom_conf}"
SSH_PORT=2222
UFW_RATE_LIMIT_SSH="false"
UFW_ALLOWED_TCP_PORTS="443 8443"
UFW_ALLOWED_UDP_PORTS="51820"
EOF

    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root --config "${custom_conf}" --only firewall
    [ "$status" -eq 0 ]
    [[ "$output" == *"ufw allow 2222/tcp"* ]]
    [[ "$output" == *"ufw allow 443/tcp"* ]]
    [[ "$output" == *"ufw allow 8443/tcp"* ]]
    [[ "$output" == *"ufw allow 51820/udp"* ]]
}
