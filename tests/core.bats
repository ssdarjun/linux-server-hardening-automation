#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
    TEST_TMPDIR="$(mktemp -d)"
}

teardown() {
    rm -rf "${TEST_TMPDIR}"
}

@test "harden.sh --help exits cleanly and displays usage" {
    run bash "${REPO_ROOT}/harden.sh" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: sudo ./harden.sh"* ]]
    [[ "$output" == *"--dry-run"* ]]
    [[ "$output" == *"--only"* ]]
}

@test "harden.sh --list succeeds even before modules are added" {
    run bash "${REPO_ROOT}/harden.sh" --list
    [ "$status" -eq 0 ]
}

@test "harden.sh rejects non-root execution without --dry-run --allow-non-root" {
    if [[ "${EUID}" -eq 0 ]]; then
        skip "Test requires non-root user"
    fi
    run bash "${REPO_ROOT}/harden.sh"
    [ "$status" -ne 0 ]
    [[ "$output" == *"must be run as root"* ]]
}

@test "harden.sh supports --dry-run --allow-non-root" {
    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root
    [ "$status" -eq 0 ]
    [[ "$output" == *"DRY-RUN mode enabled"* ]]
}

@test "lib/common.sh backup_file creates timestamped backup" {
    local src="${TEST_TMPDIR}/sample.conf"
    printf 'PermitRootLogin yes\n' > "${src}"

    run bash -c "
        source '${REPO_ROOT}/lib/common.sh'
        DRY_RUN=false
        HARDENING_BACKUP_DIR='${TEST_TMPDIR}/backups'
        HARDENING_RUN_ID='test-run'
        HARDENING_LOG_FILE='${TEST_TMPDIR}/test.log'
        backup_file '${src}'
    "
    [ "$status" -eq 0 ]
    [ -f "${TEST_TMPDIR}/backups/test-run/${src#/}" ]
    grep -q "PermitRootLogin yes" "${TEST_TMPDIR}/backups/test-run/${src#/}"
}

@test "lib/common.sh ensure_line_in_file is idempotent" {
    local target="${TEST_TMPDIR}/config.txt"
    printf 'KEY=old\nOTHER=1\n' > "${target}"

    run bash -c "
        source '${REPO_ROOT}/lib/common.sh'
        DRY_RUN=false
        HARDENING_BACKUP_DIR='${TEST_TMPDIR}/backups'
        HARDENING_RUN_ID='test-run'
        HARDENING_LOG_FILE='${TEST_TMPDIR}/test.log'
        ensure_line_in_file '${target}' '^KEY=' 'KEY=new'
        ensure_line_in_file '${target}' '^KEY=' 'KEY=new'
        ensure_line_in_file '${target}' '^ADDED=' 'ADDED=true'
    "
    [ "$status" -eq 0 ]
    [ "$(grep -c '^KEY=new$' "${target}")" -eq 1 ]
    [ "$(grep -c '^ADDED=true$' "${target}")" -eq 1 ]
    [ "$(grep -c '^OTHER=1$' "${target}")" -eq 1 ]
}

@test "lib/common.sh run_cmd skips execution during DRY_RUN" {
    local marker="${TEST_TMPDIR}/should-not-exist"
    run bash -c "
        source '${REPO_ROOT}/lib/common.sh'
        DRY_RUN=true
        HARDENING_LOG_FILE='${TEST_TMPDIR}/test.log'
        run_cmd touch '${marker}'
    "
    [ "$status" -eq 0 ]
    [ ! -f "${marker}" ]
    [[ "$output" == *"[DRY-RUN]"* ]]
}
