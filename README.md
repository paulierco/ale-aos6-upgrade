# ALE OmniSwitch AOS 6 Upgrade Automation (`OS6450` / `OS6350`)

Production-hardened **Ansible + standalone Python (Paramiko)** upgrade automation for Alcatel-Lucent Enterprise OmniSwitch **OS6450** and **OS6350** switches running **AOS 6** (e.g., upgrading to `6.7.2.222.R08` per the official ALE 6.7.2.R08 Appendix A upgrade procedure).

## Features

- **Dual execution modes:** Run via **Ansible** (`upgrade_aos6.yml`) or directly as a **standalone Python CLI** (`scripts/aos6_upgrade.py`) with zero Ansible dependency.
- **Safe read-only pre-flight by default:** Verifies model family (`OS6450` vs `OS6350`), running directory, `/flash` free space, stack topology, U-Boot/Miniboot & CPLD/FPGA minimums, and local firmware files before touching anything.
- **Automatic rollback safety gate:** Uses `reload working rollback-timeout 15` (default) and verifies **all pre-upgrade stack slots rejoin** before canceling the rollback timer or certifying. If any stack member fails to rejoin, the script aborts *without* canceling the timer so the stack rolls back automatically.
- **Legacy AOS 6 compatibility:** Pins `paramiko<4` (`ssh-dss` DSA host-key support for older `6.7.2.49.R01` switches) and checks at startup.
- **Hardware-aware FPGA handling:** Accounts for `OS6450-P10` HW rev `03` (FPGA rev `6`), includes a 5×15 s SSH reconnect retry loop after Reboot 2 (FPGA), and cleans up temporary `/flash/*.upgrade_kit` / U-Boot files.
- **Leaf-first wave planner (`scripts/plan_waves.py`):** Uses LLDP + default-gateway ARP to order daisy-chained switches into safe upgrade waves (leaves first, parents last).
- **Before vs. After reports:** Captures stack slots, interfaces UP/DOWN, speeds, PoE powered ports (exact lost/new port lists), MAC table diffs, 802.1X/NAC users, and optional SNMPv3 verification.

## Quick Start

### 1. Install dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Stage ALE firmware binaries (not included in this repo)

Download official ALE firmware packages from MyPortal and place all files for a release **flat** into `./firmware/<model>/<release_with_underscore>/` (the script automatically uploads U-Boot/Miniboot/FPGA files to `/flash/` and the `.img` files to `/flash/working/`; `./firmware/` is gitignored):

```text
firmware/
├── os6450/
│   └── 6.7.2.222_R08/
│       ├── KFbase.img
│       ├── KFeni.img
│       ├── KFos.img
│       ├── KFsecu.img
│       ├── kfu-boot.bin
│       ├── kfminiboot.bs
│       └── KFfpga.upgrade_kit
└── os6350/
    └── 6.7.2.222_R08/
        ├── KF3base.img
        ├── KF3eni.img
        ├── KF3os.img
        ├── KF3secu.img
        ├── kf3u-boot.bin
        ├── kf3miniboot.bs
        └── KF3fpga.upgrade_kit
```

**External firmware directory:** If you store firmware outside the repo (e.g. `/opt/ale-firmware/` on a jump host), pass `--fw-base /opt/ale-firmware` (or `--fw-dir /exact/path`) to the Python CLI, or `-e "fw_base=/opt/ale-firmware"` to Ansible.

### 3. Plan leaf-first waves (recommended for daisy-chained switches)

```bash
cp inventory.example.yml inventory.yml
export AOS_PASSWORD='your-password'
python3 scripts/plan_waves.py --inventory inventory.yml --gateway 192.0.2.1
```

### 4. Run via Standalone Python CLI

```bash
export AOS_PASSWORD='your-password'

# Read-only pre-flight
python3 scripts/aos6_upgrade.py \
  --host 192.0.2.11 --name sw-access-01 --user admin --mode preflight

# Execute upgrade
python3 scripts/aos6_upgrade.py \
  --host 192.0.2.11 --name sw-access-01 --user admin --mode upgrade
```

### 5. Or run via Ansible

```bash
export AOS_PASSWORD='your-password'

# Read-only pre-flight (default)
ansible-playbook -i inventory.yml upgrade_aos6.yml --limit sw-access-01

# Execute upgrade
ansible-playbook -i inventory.yml upgrade_aos6.yml --limit sw-access-01 -e "apply=true"
```

### 6. Batch summary report

```bash
python3 scripts/summarize_reports.py --inventory inventory.yml --reports-dir ./reports
```

## Optional Helpers

- `scripts/aos6_silent_ports.py`: Read-only (`--mode plan`) or apply (`--mode apply`) 802.1X/NAC silent-device configuration (`direction in`).
- `scripts/plan_waves.py`: Discovers LLDP switch-to-switch links and gateway uplink ports to group switches into safe upgrade waves.

## License

MIT — see [LICENSE](LICENSE).
