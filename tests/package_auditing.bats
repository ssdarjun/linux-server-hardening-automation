#!/usr/bin/env bats

setup() {
    REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
}

@test "harden.sh --list discovers package_auditing module" {
    run bash "${REPO_ROOT}/harden.sh" --list
    [ "$status" -eq 0 ]
    [[ "$output" == *"package_auditing"* ]]
}

@test "render_auto_upgrades_config enables daily updates and security upgrades" {
    run bash -c "
        source '${REPO_ROOT}/config/hardening.conf'
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/04_package_auditing.sh'
        render_auto_upgrades_config
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *'APT::Periodic::Update-Package-Lists "1";'* ]]
    [[ "$output" == *'APT::Periodic::Unattended-Upgrade "1";'* ]]
    [[ "$output" == *'APT::Periodic::AutocleanInterval "7";'* ]]
}

@test "render_unattended_upgrades_config includes security origins and optional mail" {
    run bash -c "
        source '${REPO_ROOT}/config/hardening.conf'
        UNATTENDED_UPGRADES_AUTO_REBOOT='true'
        UNATTENDED_UPGRADES_REBOOT_TIME='04:30'
        UNATTENDED_UPGRADES_MAIL='secops@example.com'
        source '${REPO_ROOT}/lib/common.sh'
        source '${REPO_ROOT}/modules/04_package_auditing.sh'
        render_unattended_upgrades_config
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *'-security'* ]]
    [[ "$output" == *'Unattended-Upgrade::Automatic-Reboot "true";'* ]]
    [[ "$output" == *'Unattended-Upgrade::Automatic-Reboot-Time "04:30";'* ]]
    [[ "$output" == *'Unattended-Upgrade::Mail "secops@example.com";'* ]]
}

@test "harden.sh --dry-run --allow-non-root --only package_auditing succeeds" {
    run bash "${REPO_ROOT}/harden.sh" --dry-run --allow-non-root --only package_auditing
    [ "$status" -eq 0 ]
    [[ "$output" == *"Running module: package_auditing"* ]]
    [[ "$output" == *"/etc/apt/apt.conf.d/20auto-upgrades"* ]]
    [[ "$output" == *"/etc/apt/apt.conf.d/50unattended-upgrades"* ]]
    [[ "$output" == *"apt-get autoremove --purge"* ]]
    [[ "$output" == *"Completed module: package_auditing"* ]]
}
