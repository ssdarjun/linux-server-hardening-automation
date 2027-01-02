# Linux Server Hardening Automation

Comprehensive Bash and Ansible automation scripts designed to harden Ubuntu/Linux production servers to **CIS (Center for Internet Security) Benchmarks**, eliminating default misconfigurations and securing the OS perimeter.

## Implemented Security Controls
- **Access Control:** Disables root login via SSH, enforces SSH key-only authentication (with authorized-key lockout safeguard and `sshd -t` rollback validation), hardens SSH ciphers/timeouts, sets login banners (`/etc/issue`, `/etc/issue.net`), enforces restrictive shell umask (`027`), and restricts `su` via `pam_wheel.so`.
- **Firewall Management:** Configures `ufw` to drop all incoming and routed traffic by default while enforcing loopback anti-spoofing rules, rate-limiting SSH prior to enabling, and explicitly whitelisting required TCP/UDP ports.
- **Intrusion Prevention:** Installs and configures `fail2ban` (with `systemd` journal backend, `ufw` banaction, progressive ban escalation, and an aggressive `sshd` jail) to block brute-force attack vectors.
- **Package Auditing:** Automates unattended security updates (`unattended-upgrades`, `20auto-upgrades`, `50unattended-upgrades`), purges unnecessary legacy/insecure packages (`telnet`, `rsh`, `nis`, `tftp`, `xinetd`, etc.), disables/masks legacy services, and reports held packages.

## CIS Benchmark Coverage

| Scope | Bash Module | Ansible Role | Key CIS Controls |
| :--- | :--- | :--- | :--- |
| **Access Control** | `modules/01_access_control.sh` | `roles/access_control` | CIS 1.7.1–1.7.3, 5.2.x, 5.3.7, 5.4.4 |
| **Firewall Management** | `modules/02_firewall.sh` | `roles/firewall` | CIS 3.5.1.1, 3.5.1.3, 3.5.1.4, 3.5.1.7 |
| **Intrusion Prevention** | `modules/03_intrusion_prevention.sh` | `roles/intrusion_prevention` | Brute-force mitigation (`sshd` + UFW banaction) |
| **Package Auditing** | `modules/04_package_auditing.sh` | `roles/package_auditing` | CIS 1.9, 2.2.x, 2.3.x |

## Repository Structure

```text
.
├── harden.sh                        # Main Bash hardening orchestrator
├── config/hardening.conf            # Default Bash configuration variables
├── lib/common.sh                    # Logging, dry-run, backup, and idempotency helpers
├── modules/
│   ├── 01_access_control.sh         # SSH, banners, umask, and su hardening
│   ├── 02_firewall.sh               # UFW firewall management
│   ├── 03_intrusion_prevention.sh   # Fail2ban brute-force protection
│   └── 04_package_auditing.sh       # Unattended upgrades & legacy cleanup
├── site.yml                         # Main Ansible playbook
├── inventory                        # Ansible target host inventory
├── ansible.cfg                      # Ansible runtime configuration
├── requirements.yml                 # Ansible Galaxy collections
├── group_vars/all.yml               # Default Ansible variables (mirrors hardening.conf)
├── roles/
│   ├── access_control/
│   ├── firewall/
│   ├── intrusion_prevention/
│   └── package_auditing/
└── tests/                           # Bats unit & end-to-end dry-run tests
```

## Usage Guide

Run the hardening script with administrative privileges on a fresh Ubuntu server instance:

```bash
sudo chmod +x harden.sh
sudo ./harden.sh
```

### Bash CLI Options

```bash
# Preview every action without modifying the host
sudo ./harden.sh --dry-run

# List available hardening modules
./harden.sh --list

# Run only specific modules or skip modules
sudo ./harden.sh --only access_control,firewall
sudo ./harden.sh --skip package_auditing

# Load custom configuration overrides
sudo ./harden.sh --config /path/to/custom-hardening.conf
```

### Ansible Playbook

Install required Ansible collections (if not already present), add your hosts to `inventory`, and execute the equivalent Ansible playbook:

```bash
ansible-galaxy collection install -r requirements.yml
ansible-playbook -i inventory site.yml --ask-become-pass
```

You can also preview changes with `--check --diff` or target specific scopes with `--tags`:

```bash
ansible-playbook -i inventory site.yml --check --diff --ask-become-pass
ansible-playbook -i inventory site.yml --tags "access_control,firewall" --ask-become-pass
```

> **Note:** Before disabling SSH password authentication, ensure at least one SSH public key is installed in `~/.ssh/authorized_keys` for your administrative user. Both the Bash script and Ansible playbook enforce an authorized-key pre-check by default to prevent accidental lockout.

## Testing & Validation

```bash
bash -n harden.sh lib/common.sh modules/*.sh
shellcheck -x harden.sh lib/common.sh modules/*.sh
yamllint --strict -c .yamllint.yml .
ansible-playbook -i inventory site.yml --syntax-check
bats tests/
```

## License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
