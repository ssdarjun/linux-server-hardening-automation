#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
}

@test "E2E: harden.sh --dry-run executes all 4 CIS modules in order" {
    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root
    [ "$status" -eq 0 ]
    [[ "$output" == *"Running module: access_control"* ]]
    [[ "$output" == *"Running module: firewall"* ]]
    [[ "$output" == *"Running module: intrusion_prevention"* ]]
    [[ "$output" == *"Running module: package_auditing"* ]]
    [[ "$output" == *"Modules executed: 4 | Modules skipped: 0"* ]]

    local l1 l2 l3 l4
    l1="$(printf '%s\n' "$output" | grep -n "Running module: access_control" | head -n1 | cut -d: -f1)"
    l2="$(printf '%s\n' "$output" | grep -n "Running module: firewall" | head -n1 | cut -d: -f1)"
    l3="$(printf '%s\n' "$output" | grep -n "Running module: intrusion_prevention" | head -n1 | cut -d: -f1)"
    l4="$(printf '%s\n' "$output" | grep -n "Running module: package_auditing" | head -n1 | cut -d: -f1)"
    [ "$l1" -lt "$l2" ]
    [ "$l2" -lt "$l3" ]
    [ "$l3" -lt "$l4" ]
}

@test "E2E: harden.sh --skip skips selected modules accurately" {
    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root --skip firewall,package_auditing
    [ "$status" -eq 0 ]
    [[ "$output" == *"Running module: access_control"* ]]
    [[ "$output" == *"Skipping module: firewall"* ]]
    [[ "$output" == *"Running module: intrusion_prevention"* ]]
    [[ "$output" == *"Skipping module: package_auditing"* ]]
    [[ "$output" == *"Modules executed: 2 | Modules skipped: 2"* ]]
}

@test "E2E: Ansible playbook exposes all 4 role tags" {
    if ! command -v ansible-playbook >/dev/null 2>&1; then
        skip "ansible-playbook not installed"
    fi
    run ansible-playbook -i "${REPO_ROOT}/inventory" "${REPO_ROOT}/site.yml" --list-tags
    [ "$status" -eq 0 ]
    [[ "$output" == *"access_control"* ]]
    [[ "$output" == *"firewall"* ]]
    [[ "$output" == *"intrusion_prevention"* ]]
    [[ "$output" == *"package_auditing"* ]]
}
