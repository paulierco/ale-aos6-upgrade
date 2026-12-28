#!/usr/bin/env python3
"""
AOS 6 OmniSwitch OS6450 upgrade helper (Paramiko SSH + SFTP/FTP).

Follows Alcatel-Lucent Enterprise OmniSwitch 6350/6450 Release 6.7.2.R08
upgrade instructions (Appendix A, 672R08RN_033558-00_revA) + full OS6560
feature parity:
  - Fast prompt detection (`->` and `<hostname>`)
  - Live per-command progress logging + raw CLI transcript
  - Live SFTP transfer % progress / FTP binary upload status
  - Reboot heartbeats while waiting for SSH
  - Pre-flight: model, AOS 6.x version, running-directory, free flash,
    auto-cleanup of old *.log/*.pmd/*.tar if low, stack topology, and
    U-Boot/Miniboot + CPLD/FPGA minimum requirements table
  - PoE Before/After + exact PoE Lost / PoE New port lists (`show lanpower <slot>`)
  - Full interface UP/DOWN + speed breakdown (10M/100M/1G/10G)
  - Full MAC table Before/After diff (access ports vs uplink 0/x counts)
  - Full NAC / 802.1x Before/After diff (`show 802.1x users` + `show aaa-device all-users`)
  - Optional silent-device remediation hook (`aos6_silent_ports.py`)
  - Optional read-only SNMPv3 reachability check (`snmpwalk`)
  - Official upgrade sequence:
      1. Upload kfu-boot.bin, kfminiboot.bs, KFfpga.upgrade_kit -> /flash/
         and KFbase.img, KFeni.img, KFos.img, KFsecu.img -> /flash/working/
      2. Verify exact byte sizes on the switch.
      3. If U-Boot/Miniboot update required:
           update uboot all ; update miniboot all
      4. Reboot 1: `reload working rollback-timeout 15` (default 15m safety rollback; 0 = no rollback-timeout).
      5. Verify `show microcode` shows target release on all 4 images.
      6. Certify: `copy working certified flash-synchro` (stack) or `copy working certified` (standalone).
      7. If CPLD/FPGA update required (or --force-fpga):
           update fpga ni all (stack) or update fpga cmm (standalone)
         (auto-reboots; wait for SSH).
      8. Cleanup temporary files from /flash.
      9. Save unified Before vs. After report (compatible with summarize_upgrade_reports.py).
"""

from __future__ import annotations

import argparse
import ftplib
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    import paramiko
except ImportError as exc:
    raise SystemExit(f"paramiko is required: {exc}")


def check_paramiko_version() -> None:
    """Warn/fail cleanly if paramiko >= 4 (which dropped ssh-dss for legacy AOS 6.7.2.49)."""
    major = int(str(getattr(paramiko, "__version__", "3.0")).split(".")[0])
    if major >= 4:
        raise RuntimeError(
            f"Unsupported paramiko {paramiko.__version__}: paramiko 4.x removed ssh-dss (DSA) "
            "host keys required by older AOS 6 switches. Install 'paramiko>=3.4,<4'."
        )

# Unified AOS 6 platform matrix (per official 672R08RN_033558-00_revA pp. 15-17)
PLATFORM_MATRIX: dict[str, dict[str, Any]] = {
    "OS6450": {
        "folder": "os6450",
        "images": ("KFbase.img", "KFeni.img", "KFos.img", "KFsecu.img"),
        "uboot_files": ("kfu-boot.bin", "kfminiboot.bs"),
        "fpga_file": "KFfpga.upgrade_kit",
        "requirements": (
            (r"OS6450-(?:P10L?|10M)\b", "6.7.1.54.R02", 11),
            (r"OS6450-10L?\b", "6.7.1.54.R02", 6),
            (r"OS6450-P10S\b", "6.6.5.41.R02", 7),
            (r"OS6450-U24S\b", "6.6.5.41.R02", 6),
            (r"OS6450-U24\b", "6.6.3.259.R01", 4),
            (r"OS6450-(?:24XM|24X|P24X|P48X)\b", "6.7.1.54.R02", 11),
            (r"OS6450-(?:P24L|P48L)\b", "6.6.4.54.R01", 11),
            (r"OS6450-(?:24L|48L)\b", "6.6.4.54.R01", 6),
            (r"OS6450-(?:P24|P48)\b", "6.6.3.259.R01", 11),
            (r"OS6450-(?:24|48)\b", "6.6.3.259.R01", 6),
        ),
        "default_req": ("6.7.1.54.R02", 11),
    },
    "OS6350": {
        "folder": "os6350",
        "images": ("KF3base.img", "KF3eni.img", "KF3os.img", "KF3secu.img"),
        "uboot_files": ("kf3miniboot.bs", "kf3u-boot.bin"),
        "fpga_file": "KF3fpga.upgrade_kit",
        "requirements": (
            (r"OS6350-(?:P10|10)\b", "6.7.1.69.R01", 4),
            (r"OS6350-(?:P24|24|P48|48)\b", "6.7.1.69.R01", 12),
        ),
        "default_req": ("6.7.1.69.R01", 12),
    },
}

# Backwards-compatible aliases
AOS_IMAGES = PLATFORM_MATRIX["OS6450"]["images"]
UBOOT_FILES = PLATFORM_MATRIX["OS6450"]["uboot_files"]
FPGA_FILE = PLATFORM_MATRIX["OS6450"]["fpga_file"]
OS6450_REQUIREMENTS = PLATFORM_MATRIX["OS6450"]["requirements"]


def detect_platform_family(model: str) -> str:
    upper = (model or "").upper()
    if upper.startswith("OS6450"):
        return "OS6450"
    if upper.startswith("OS6350"):
        return "OS6350"
    return "UNKNOWN"

# Matches default "->", custom AOS 6 prompts like "sw-access-01>", or privileged "#"
PROMPT_RE = re.compile(r"(?:->|[A-Za-z0-9._:/@-]+[>#])\s*$")


# Empirical baseline durations (minutes) — refined by estimate_total_seconds()
PLATFORM_ETA_MIN: dict[str, int] = {
    "OS6350": 17,
    "OS6450": 15,
}

_RUN_START_TS: float = 0.0
_RUN_EST_SEC: int = 0
_RUN_LAST_PCT: int = 0


def estimate_total_seconds(
    family: str,
    slot_count: int = 1,
    uboot_needs_update: bool = False,
    fpga_needs_update: bool = False,
) -> int:
    """Estimate total AOS 6 upgrade duration in seconds from empirical multi-stack medians."""
    fam = (family or "OS6450").upper()
    slots = max(1, int(slot_count or 1))
    if fam == "OS6350":
        total = 830 + min(slots - 1, 1) * 190 + max(slots - 2, 0) * 110
    else:
        total = 675 + min(slots - 1, 1) * 195 + max(slots - 2, 0) * 100
    if uboot_needs_update:
        total += 130
    if fpga_needs_update:
        total += 450
    return total


def log_progress(
    log_path: Path | None,
    host: str,
    pct: int,
    msg: str,
    eta_total_min: int | None = None,
    force_pct: bool = False,
) -> None:
    global _RUN_LAST_PCT
    if not log_path:
        return
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if pct > 0 and not force_pct:
            pct = max(_RUN_LAST_PCT, min(100, pct))
            _RUN_LAST_PCT = pct
        filled = max(0, min(20, pct // 5))
        bar = ("#" * filled) + ("-" * (20 - filled))
        el = max(0, int(time.time() - _RUN_START_TS)) if _RUN_START_TS > 0 else 0
        el_str = f" | Elapsed {el // 60:02d}m{el % 60:02d}s" if _RUN_START_TS > 0 else ""
        est_sec = _RUN_EST_SEC if _RUN_EST_SEC > 0 else (int(eta_total_min * 60) if eta_total_min else 0)
        eta_str = ""
        if pct >= 100:
            eta_str = " | ETA 00m00s"
        elif est_sec > 0 and pct > 0:
            rem_pct = int(est_sec * (100 - pct) / 100)
            rem_el = max(0, est_sec - el)
            rem = (rem_pct + rem_el) // 2 if el > 0 else rem_pct
            eta_str = f" | ETA ~{rem // 60:02d}m{rem % 60:02d}s"
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"{ts} [{bar}] {pct:3d}%{el_str}{eta_str} | {host} | {msg}\n")
    except OSError:
        pass


def log_transcript(transcript_path: Path | None, header: str, body: str = "") -> None:
    if not transcript_path:
        return
    try:
        transcript_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with transcript_path.open("a", encoding="utf-8") as fh:
            fh.write(f"\n[{ts}] >>> {header}\n")
            if body:
                fh.write(body.rstrip() + "\n")
    except OSError:
        pass


def parse_version_tuple(ver: str) -> tuple[int, ...]:
    """Parse ALE AOS version into a semantically comparable tuple.

    In ALE versioning the release train (R02, R04, R08) outranks the build
    number, e.g. 6.7.1.54.R02 > 6.7.1.69.R01 and 8.10.105.R04 > 8.10.115.R01.
    Returns (major, minor, maint, r_train, build).
    """
    if not ver:
        return (0, 0, 0, 0, 0)
    s = ver.strip()
    # 4-part AOS 6 format: 6.7.2.221.R08
    m4 = re.search(r"(\d+)\.(\d+)\.(\d+)\.(\d+)\.R(\d+)", s, re.I)
    if m4:
        return (int(m4.group(1)), int(m4.group(2)), int(m4.group(3)), int(m4.group(5)), int(m4.group(4)))
    # 3-part AOS 8 format: 8.10.105.R04
    m3 = re.search(r"(\d+)\.(\d+)\.(\d+)\.R(\d+)", s, re.I)
    if m3:
        return (int(m3.group(1)), int(m3.group(2)), 0, int(m3.group(4)), int(m3.group(3)))
    # Filename order: 8.10.R04.105 or 6.7.2.R08
    mr = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?\.R(\d+)(?:\.(\d+))?", s, re.I)
    if mr:
        return (
            int(mr.group(1)),
            int(mr.group(2)),
            int(mr.group(3) or 0),
            int(mr.group(4)),
            int(mr.group(5) or 0),
        )
    nums = [int(n) for n in re.findall(r"\d+", s)]
    return tuple(nums) if nums else (0, 0, 0, 0, 0)


def get_requirements(model: str) -> tuple[str, int]:
    fam = detect_platform_family(model)
    cfg = PLATFORM_MATRIX.get(fam, PLATFORM_MATRIX["OS6450"])
    for pattern, min_uboot, min_cpld in cfg["requirements"]:
        if re.search(pattern, model, re.I):
            return min_uboot, min_cpld
    return cfg["default_req"]


def is_poe_model(model: str) -> bool:
    return bool(re.search(r"OS6[34]50-P", model, re.I))


def connect_ssh(host: str, user: str, password: str, timeout: int = 20) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=host,
        username=user,
        password=password,
        timeout=timeout,
        allow_agent=False,
        look_for_keys=False,
        banner_timeout=timeout,
        auth_timeout=timeout,
    )
    return client


def open_shell(client: paramiko.SSHClient) -> paramiko.Channel:
    chan = client.invoke_shell(term="vt100", width=220, height=1000)
    chan.settimeout(10)
    banner = _drain_until_prompt(chan, timeout=20)
    # Dynamically learn the exact prompt string (handles prompts with spaces/special chars)
    lines = [ln.strip() for ln in banner.replace("\r", "").splitlines() if ln.strip()]
    if lines and (lines[-1].endswith(">") or lines[-1].endswith("#") or lines[-1].endswith("->")):
        setattr(chan, "_learned_prompt_re", re.compile(re.escape(lines[-1]) + r"\s*$"))
    return chan


def _matches_prompt(chan: paramiko.Channel, text: str) -> bool:
    stripped = text.rstrip()
    if PROMPT_RE.search(stripped):
        return True
    learned = getattr(chan, "_learned_prompt_re", None)
    return bool(learned and learned.search(stripped))


def _drain_until_prompt(chan: paramiko.Channel, timeout: int = 60, confirm_y: bool = False) -> str:
    buf = ""
    deadline = time.time() + timeout
    answered_confirm = False
    while time.time() < deadline:
        if chan.recv_ready():
            chunk = chan.recv(65535).decode("utf-8", errors="replace")
            buf += chunk
            if re.search(r"--More--|Press any key", buf[-80:], re.I):
                chan.send(" ")
                buf = re.sub(r"--More--|Press any key[^\r\n]*", "", buf)
            if confirm_y and not answered_confirm and re.search(r"\(Y/N\)|Are you sure|Confirm", buf[-120:], re.I):
                chan.send("y\n")
                answered_confirm = True
            if _matches_prompt(chan, buf):
                break
        elif chan.closed or chan.exit_status_ready():
            break
        else:
            time.sleep(0.15)
    return buf


def run_cmd(
    chan: paramiko.Channel,
    cmd: str,
    timeout: int = 60,
    confirm_y: bool = False,
    log_path: Path | None = None,
    transcript_path: Path | None = None,
    host: str = "",
    pct: int = 0,
) -> str:
    t0 = time.time()
    if log_path and host:
        log_progress(log_path, host, pct, f"CMD start: {cmd}")
    chan.send(cmd + "\n")
    raw = _drain_until_prompt(chan, timeout=timeout, confirm_y=confirm_y)
    lines = raw.splitlines()
    if lines and cmd.strip() in lines[0]:
        lines = lines[1:]
    if lines and _matches_prompt(chan, lines[-1]):
        lines = lines[:-1]
    out = "\n".join(lines).strip()
    elapsed = time.time() - t0
    if log_path and host:
        log_progress(log_path, host, pct, f"CMD done: {cmd} ({elapsed:.1f}s, {len(out)} bytes)")
    log_transcript(transcript_path, f"{cmd} ({elapsed:.1f}s)", out)
    return out


def check_cmd_error(label: str, output: str) -> None:
    if re.search(r"(?im)^\s*(?:ERROR|ERR|Invalid|Failed to|Can't |Cannot )", output):
        raise RuntimeError(f"{label} returned error: {output.strip()[:400]}")


def parse_free_flash(show_system: str, freespace_out: str) -> int:
    for text in (freespace_out, show_system):
        m = re.search(r"(\d+)\s+bytes\s+free", text, re.I)
        if m:
            return int(m.group(1))
        m = re.search(r"Available\s*\(bytes\)\s*:\s*(\d+)", text, re.I)
        if m:
            return int(m.group(1))
    return 0


def parse_ni_slots(show_ni: str) -> list[dict[str, Any]]:
    slots: list[dict[str, Any]] = []
    blocks = re.split(r"(?=Module in slot\s+\d+)", show_ni)
    for blk in blocks:
        sm = re.search(r"Module in slot\s+(\d+)", blk)
        if not sm:
            continue
        mm = re.search(r"Model Name:\s*([^\r\n,]+)", blk)
        fpga_m = re.search(r"FPGA\s*-\s*Physical\s+\d+:\s*([0-9]+)/", blk)
        uboot_m = re.search(r"UBOOT-miniboot Version\s*:\s*([0-9A-Za-z._-]+)", blk, re.I)
        op_m = re.search(r"Operational Status:\s*([^\r\n,]+)", blk)
        hwrev_m = re.search(r"Hardware Revision:\s*([0-9A-Za-z._-]+)", blk, re.I)
        slots.append(
            {
                "slot": int(sm.group(1)),
                "model": mm.group(1).strip() if mm else "",
                "status": op_m.group(1).strip() if op_m else "",
                "fpga": int(fpga_m.group(1)) if fpga_m else 0,
                "uboot_miniboot": uboot_m.group(1).strip() if uboot_m else "",
                "hw_rev": hwrev_m.group(1).strip() if hwrev_m else "",
            }
        )
    return slots


def parse_hw_info(show_hw: str) -> dict[str, Any]:
    mb_m = re.search(r"Miniboot Version\s*:\s*([0-9A-Za-z._-]+)", show_hw, re.I)
    fpga_m = re.search(r"FPGA Revision Register\s*:\s*(\d+)", show_hw, re.I)
    return {
        "miniboot": mb_m.group(1).strip() if mb_m else "",
        "fpga": int(fpga_m.group(1)) if fpga_m else 0,
    }


def parse_aos_version(show_sys: str, show_micro: str) -> str:
    for text in (show_sys, show_micro):
        m = re.search(r"(6\.\d+\.\d+\.\d+\.R\d+|6\.\d+\.\d+\.R\d+)", text)
        if m:
            return m.group(1)
    return "UNKNOWN"


def parse_ls_sizes(ls_out: str) -> dict[str, int]:
    sizes: dict[str, int] = {}
    for line in ls_out.splitlines():
        m = re.match(r"^\s*[-dlrwx]{3,10}\s+(?:\d+\s+)?(\d+)\s+\w+\s+\d+\s+[\d:]+\s+(\S+)\s*$", line)
        if m:
            sizes[m.group(2)] = int(m.group(1))
    return sizes


def parse_interfaces_status(show_if: str) -> tuple[list[str], int, dict[str, int]]:
    """
    Parse AOS 6 `show interfaces status`:
      2/44  Enable    100   Full    NA      Auto   Auto    NA      -
      2/45  Enable    -      -      -       Auto   Auto    NA      -
      2/49   -      10000   Full    NA      10000  Full    NA      -
    """
    up_ports: list[str] = []
    down_count = 0
    speeds: dict[str, int] = {"10": 0, "100": 0, "1000": 0, "10000": 0}
    for line in show_if.splitlines():
        m = re.match(r"^\s*(\d+/\d+)\s+(?:Enable|Disable|en|dis|-)\s+(\S+)", line, re.I)
        if not m:
            continue
        port, speed = m.group(1), m.group(2)
        if speed in ("-", "0") or speed.lower() in ("down", "na"):
            down_count += 1
        else:
            up_ports.append(port)
            if speed in speeds:
                speeds[speed] += 1
    return up_ports, down_count, speeds


def parse_poe_powered_ports(poe_texts: list[str]) -> list[str]:
    """Parse active PoE powered ports from AOS 6 `show lanpower <slot>` output.
    Example line:
      1     31000            15400       Powered      Low      ON        3
    """
    powered: set[str] = set()
    for slot_idx, txt in enumerate(poe_texts, 1):
        for line in txt.splitlines():
            m = re.match(r"^\s*(\d+)\s+\d+\s+([1-9]\d*)\s+(\S+)", line)
            if m:
                powered.add(f"{slot_idx}/{m.group(1)}")
                continue
            m2 = re.match(r"^\s*(\d+/\d+)\s+\d+\s+([1-9]\d*)\s+(\S+)", line)
            if m2:
                powered.add(m2.group(1))
    return sorted(powered)


def parse_mac_entries(show_mac: str) -> tuple[int, list[str]]:
    """Parse AOS 6 `show mac-address-table` (6 columns: Vlan, Mac, Type, Protocol, Operation, Interface)."""
    m = re.search(r"Total number of Valid MAC addresses above\s*=\s*(\d+)", show_mac, re.I)
    rows: list[str] = []
    for line in show_mac.splitlines():
        rm6 = re.match(r"^\s*(\d+)\s+([0-9a-fA-F:]{17})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if rm6:
            rows.append(
                f"VLAN | {rm6.group(1)} | {rm6.group(2).lower()} | {rm6.group(3)} | {rm6.group(5)} | {rm6.group(6)}"
            )
            continue
        rm5 = re.match(r"^\s*(\d+)\s+([0-9a-fA-F:]{17})\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if rm5:
            rows.append(
                f"VLAN | {rm5.group(1)} | {rm5.group(2).lower()} | {rm5.group(3)} | {rm5.group(4)} | {rm5.group(5)}"
            )
    cnt = int(m.group(1)) if m else len(rows)
    return cnt, rows


def check_ftp_login(host: str, user: str, password: str, timeout: int = 15) -> tuple[bool, str]:
    """Quick read-only FTP authentication check during pre-flight."""
    try:
        with ftplib.FTP(host, timeout=timeout) as ftp:
            ftp.login(user, password)
        return True, "OK"
    except ftplib.error_perm as exc:
        msg = str(exc)
        if "530" in msg:
            return False, (
                f"FTP login failed ({msg}). Check switch AAA config — if SSH works, "
                "add: aaa authentication ftp <radius-servers> \"local\" && write memory"
            )
        return False, f"FTP error: {msg}"
    except Exception as exc:
        return False, f"FTP unreachable on port 21: {exc}"


def parse_nac_entries(show_1x: str, show_aaa: str) -> list[str]:
    """Extract normalized, deduplicated NAC/802.1x user lines by (slot/port, mac).
    Avoids double-counting `02/09` (show 802.1x users) vs `2/9` (show aaa-device all-users).
    """
    if re.search(r"(?i)no 802\.1x ports configured", show_1x):
        show_1x = ""
    by_key: dict[tuple[str, str], str] = {}

    def _norm_port(raw_port: str) -> str:
        parts = raw_port.split("/")
        return "/".join(str(int(p)) if p.isdigit() else p for p in parts)

    for line in show_aaa.splitlines():
        m = re.match(r"^\s*(\d+/\d+)\s+([0-9a-fA-F:]{17})\s+(\S+)\s+(\S+)", line)
        if m:
            port = _norm_port(m.group(1))
            mac = m.group(2).lower()
            by_key[(port, mac)] = f"{port} | {mac} | {m.group(3)} | {m.group(4)}"
    for line in show_1x.splitlines():
        m = re.match(r"^\s*(\d+/\d+)\s+([0-9a-fA-F:]{17})\s+(\S+)(?:\s+(\S+))?", line)
        if m:
            port = _norm_port(m.group(1))
            mac = m.group(2).lower()
            key = (port, mac)
            if key not in by_key:
                by_key[key] = f"{port} | {mac} | {m.group(3)} | {m.group(4) or '-'}"
    return sorted(by_key.values())


def run_snmpv3_check(host: str, snmp_password: str, snmp_user: str = "snmpv3ro") -> tuple[bool, int]:
    if not snmp_password:
        return False, -1
    try:
        proc = subprocess.run(
            [
                "snmpwalk", "-v3", "-l", "authPriv", "-u", snmp_user,
                "-a", "MD5", "-A", snmp_password,
                "-x", "DES", "-X", snmp_password,
                "-t", "3", "-r", "1", host, "1.3.6.1.2.1.1.1.0",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return proc.returncode == 0, proc.returncode
    except Exception:
        return False, -2


def transfer_files(
    host: str,
    user: str,
    password: str,
    uploads: list[tuple[Path, str]],
    log_path: Path | None = None,
    display_name: str = "",
    pct: int = 25,
) -> None:
    label_host = display_name or host
    total_all_bytes = sum(max(1, lp.stat().st_size) for lp, _ in uploads)
    sent_prev_bytes = 0
    with ftplib.FTP(host, timeout=60) as ftp:
        ftp.login(user, password)
        for idx, (local_path, remote_path) in enumerate(uploads, 1):
            remote_dir, remote_name = remote_path.rsplit("/", 1)
            ftp.cwd(remote_dir)
            total_sz = local_path.stat().st_size
            sent = [0]
            last_bucket = [-1]

            def _ftp_cb(chunk: bytes, name: str = local_path.name) -> None:
                sent[0] += len(chunk)
                if total_sz <= 0:
                    return
                ratio = int((sent[0] * 100) / total_sz)
                bucket = ratio // 25
                if bucket > last_bucket[0] or sent[0] >= total_sz:
                    last_bucket[0] = bucket
                    overall_frac = min(1.0, (sent_prev_bytes + sent[0]) / max(total_all_bytes, 1))
                    cur_pct = 12 + int(round(overall_frac * 26))
                    log_progress(
                        log_path,
                        label_host,
                        cur_pct,
                        f"FTP [{idx}/{len(uploads)}] {name}: {sent[0] / 1048576:.2f}/{total_sz / 1048576:.2f} MB ({ratio}%)",
                    )

            cur_start_pct = 12 + int(round((sent_prev_bytes / max(total_all_bytes, 1)) * 26))
            log_progress(log_path, label_host, cur_start_pct, f"FTP [{idx}/{len(uploads)}] start {local_path.name} -> {remote_path}")
            with local_path.open("rb") as fh:
                ftp.storbinary(f"STOR {remote_name}", fh, blocksize=32768, callback=_ftp_cb)
            sent_prev_bytes += total_sz
            cur_end_pct = 12 + int(round((sent_prev_bytes / max(total_all_bytes, 1)) * 26))
            log_progress(log_path, label_host, cur_end_pct, f"FTP [{idx}/{len(uploads)}] done {local_path.name}")


def _ping_once(host: str, timeout: int = 2) -> bool:
    """Return True if host answers a single ICMP echo request."""
    cmd = ["ping", "-c", "1", "-W", str(timeout), host]
    if sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout * 1000), host]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 2)
        return proc.returncode == 0
    except Exception:
        return False


def wait_for_port_down(
    host: str,
    port: int,
    timeout: int = 120,
    log_path: Path | None = None,
    display_name: str = "",
    pct: int = 56,
    label: str = "Reboot",
) -> bool:
    """Wait until the switch actually goes offline (confirms reboot started).

    Prefers ICMP ping over rapid TCP port-22 connects so AOS 6 OpenSSH 5.0
    MaxStartups slots are never exhausted while a multi-unit stack syncs before reboot.
    Falls back to gentle 15s TCP probing if ICMP is blocked.
    """
    label_host = display_name or host
    start = time.time()
    deadline = start + timeout
    use_icmp = _ping_once(host, timeout=2)
    if use_icmp:
        miss_streak = 0
        while time.time() < deadline:
            if _ping_once(host, timeout=2):
                miss_streak = 0
                time.sleep(5)
            else:
                miss_streak += 1
                if miss_streak >= 2:
                    log_progress(log_path, label_host, pct, f"{label}: switch went offline (ICMP down after {int(time.time() - start)}s)")
                    return True
                time.sleep(3)
        log_progress(log_path, label_host, pct, f"{label}: ICMP stayed UP for {timeout}s — continuing to check running version")
        return False

    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=3):
                time.sleep(15)
        except OSError:
            log_progress(log_path, label_host, pct, f"{label}: switch went offline (port {port} down after {int(time.time() - start)}s)")
            return True
    log_progress(log_path, label_host, pct, f"{label}: port {port} stayed UP for {timeout}s — continuing to check running version")
    return False


def wait_for_port(
    host: str,
    port: int,
    delay: int,
    timeout: int,
    log_path: Path | None = None,
    display_name: str = "",
    pct: int = 60,
    label: str = "Reboot",
) -> bool:
    label_host = display_name or host
    if delay > 0:
        log_progress(log_path, label_host, pct, f"{label}: initial wait {delay}s before polling port {port}")
        time.sleep(delay)
    start = time.time()
    deadline = start + timeout
    last_beat = 0.0
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=5):
                log_progress(log_path, label_host, pct, f"{label}: SSH port {port} is UP after {int(time.time() - start)}s")
                return True
        except OSError:
            elapsed = time.time() - start
            if elapsed - last_beat >= 20:
                last_beat = elapsed
                log_progress(log_path, label_host, pct, f"{label}: waiting for port {port}... {int(elapsed)}s/{timeout}s")
            time.sleep(10)
    log_progress(log_path, label_host, pct, f"{label}: TIMEOUT waiting for port {port} after {timeout}s")
    return False


def collect_snapshot(
    chan: paramiko.Channel,
    log_path: Path | None = None,
    transcript_path: Path | None = None,
    host: str = "",
    pct: int = 5,
) -> dict[str, Any]:
    kw = dict(log_path=log_path, transcript_path=transcript_path, host=host, pct=pct)
    show_sys = run_cmd(chan, "show system", timeout=30, **kw)
    show_micro = run_cmd(chan, "show microcode", timeout=30, **kw)
    show_dir = run_cmd(chan, "show running-directory", timeout=30, **kw)
    show_ni = run_cmd(chan, "show ni", timeout=45, **kw)
    show_hw = run_cmd(chan, "show hardware info", timeout=30, **kw)
    freespace = run_cmd(chan, "freespace", timeout=30, **kw)
    show_if = run_cmd(chan, "show interfaces status", timeout=45, **kw)
    show_mac = run_cmd(chan, "show mac-address-table", timeout=60, **kw)
    show_1x = run_cmd(chan, "show 802.1x users", timeout=45, **kw)
    show_aaa = run_cmd(chan, "show aaa-device all-users", timeout=45, **kw)

    slots = parse_ni_slots(show_ni)
    poe_texts: list[str] = []
    if any(is_poe_model(s.get("model", "")) for s in slots) or is_poe_model(show_sys):
        for s in slots:
            if is_poe_model(s.get("model", "")):
                poe_texts.append(run_cmd(chan, f"show lanpower {s['slot']}", timeout=30, **kw))

    return {
        "show_system": show_sys,
        "show_microcode": show_micro,
        "show_running_directory": show_dir,
        "show_ni": show_ni,
        "show_hardware_info": show_hw,
        "freespace": freespace,
        "show_interfaces_status": show_if,
        "show_mac_address_table": show_mac,
        "show_8021x_users": show_1x,
        "show_aaa_users": show_aaa,
        "show_lanpower": poe_texts,
    }


def evaluate_preflight(
    host: str,
    fw_dir: Path | None,
    fw_base: Path,
    target_version: str,
    min_free_bytes: int,
    force_uboot: bool,
    force_fpga: bool,
    snap: dict[str, Any],
) -> dict[str, Any]:
    slots = parse_ni_slots(snap["show_ni"])
    hw = parse_hw_info(snap["show_hardware_info"])
    model = slots[0]["model"] if slots else ""
    if not model:
        mm = re.search(r"(OS6[34]50-\S+)", snap["show_system"])
        model = mm.group(1) if mm else "UNKNOWN"
    family = detect_platform_family(model)
    plat = PLATFORM_MATRIX.get(family, PLATFORM_MATRIX["OS6450"])
    resolved_fw_dir = fw_dir if fw_dir is not None else (fw_base / plat["folder"] / target_version.replace(".R", "_R"))
    plat_images = plat["images"]
    plat_uboot = plat["uboot_files"]
    plat_fpga = plat["fpga_file"]

    current_aos = parse_aos_version(snap["show_system"], snap["show_microcode"])
    free_bytes = parse_free_flash(snap["show_system"], snap["freespace"])
    is_stack = len(slots) > 1
    running_dir = snap["show_running_directory"]
    certified = "CERTIFIED" in running_dir
    synchronized = ("SYNCHRONIZED" in running_dir) and ("NOT SYNCHRONIZED" not in running_dir)
    is_working = "WORKING" in running_dir

    min_uboot, min_cpld = get_requirements(model)
    # OS6450-P10 HW rev 03 stays at FPGA rev 6 even after `update fpga cmm` completes
    slot_hw_revs = [s.get("hw_rev", "").lstrip("0") for s in slots if s.get("hw_rev")]
    if re.search(r"OS6450-P10\b", model, re.I) and slot_hw_revs and all(r == "3" for r in slot_hw_revs):
        min_cpld = min(min_cpld, 6)
    slot_uboot_vers = [s["uboot_miniboot"] for s in slots if s.get("uboot_miniboot")]
    if not slot_uboot_vers and hw.get("miniboot"):
        slot_uboot_vers = [hw["miniboot"]]
    slot_fpgas = [s["fpga"] for s in slots if s.get("fpga")]
    if not slot_fpgas and hw.get("fpga"):
        slot_fpgas = [hw["fpga"]]

    uboot_needs_update = force_uboot or any(
        parse_version_tuple(v) < parse_version_tuple(min_uboot) for v in slot_uboot_vers
    )
    fpga_needs_update = force_fpga or any(f < min_cpld for f in slot_fpgas)

    required_files = list(plat_images)
    if uboot_needs_update:
        required_files.extend(plat_uboot)
    if fpga_needs_update:
        required_files.append(plat_fpga)
    missing_local = [f for f in required_files if not (resolved_fw_dir / f).is_file()]

    up_ports, down_cnt, speeds = parse_interfaces_status(snap["show_interfaces_status"])
    poe_ports = parse_poe_powered_ports(snap.get("show_lanpower", []))
    mac_cnt, _ = parse_mac_entries(snap["show_mac_address_table"])
    nac_entries = parse_nac_entries(snap["show_8021x_users"], snap.get("show_aaa_users", ""))

    errors: list[str] = []
    if family == "UNKNOWN":
        errors.append(f"Unsupported model for AOS 6 playbook (expected OS6350 or OS6450): {model}")
    if not current_aos.startswith("6."):
        errors.append(f"Current AOS is not 6.x: {current_aos}")
    if free_bytes and free_bytes < min_free_bytes:
        errors.append(f"Low /flash free space: {free_bytes} bytes < required {min_free_bytes}")
    if missing_local:
        errors.append(f"Missing local firmware files in {resolved_fw_dir}: {missing_local}")

    return {
        "host": host,
        "family": family,
        "fw_dir": str(resolved_fw_dir),
        "images": list(plat_images),
        "uboot_files": list(plat_uboot),
        "fpga_file": plat_fpga,
        "model": model,
        "current_aos": current_aos,
        "target_aos": target_version,
        "already_on_target": target_version in current_aos,
        "slots": slots,
        "slot_count": len(slots),
        "is_stack": is_stack,
        "is_poe": is_poe_model(model),
        "free_flash_bytes": free_bytes,
        "is_working": is_working,
        "certified": certified,
        "synchronized": synchronized,
        "min_uboot_required": min_uboot,
        "current_uboot_miniboot": slot_uboot_vers,
        "uboot_needs_update": uboot_needs_update,
        "min_cpld_required": min_cpld,
        "current_fpga": slot_fpgas,
        "fpga_needs_update": fpga_needs_update,
        "missing_local_files": missing_local,
        "interfaces_up_count": len(up_ports),
        "interfaces_down_count": down_cnt,
        "interface_speeds": speeds,
        "poe_powered_count": len(poe_ports),
        "mac_count": mac_cnt,
        "nac_users_count": len(nac_entries),
        "errors": errors,
        "preflight_ok": len(errors) == 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", required=True)
    ap.add_argument("--name", default="")
    ap.add_argument("--user", required=True)
    ap.add_argument("--mode", choices=("preflight", "upgrade"), default="preflight")
    ap.add_argument("--fw-dir", default="", help="Explicit firmware directory override (auto-picked from --fw-base if omitted)")
    ap.add_argument("--fw-base", default="./firmware")
    ap.add_argument("--target-version", default="6.7.2.222.R08")
    ap.add_argument("--reports-dir", default="./reports")
    ap.add_argument("--snmp-user", default=os.environ.get("SNMPV3_RO_USER", "snmpv3ro"))
    ap.add_argument("--min-free-bytes", type=int, default=20971520)
    ap.add_argument("--auto-cleanup-flash", action="store_true")
    ap.add_argument("--auto-fix-silent", action="store_true")
    ap.add_argument("--force-uboot", action="store_true")
    ap.add_argument("--force-fpga", action="store_true")
    ap.add_argument("--force-upgrade", action="store_true")
    ap.add_argument("--reboot-wait", type=int, default=600)
    ap.add_argument("--rollback-timeout", type=int, default=15)
    ap.add_argument("--settle-seconds", type=int, default=45)
    ap.add_argument("--telemetry-settle", type=int, default=120)
    args = ap.parse_args()

    password = os.environ.get("AOS_PASSWORD", "")
    snmp_password = os.environ.get("SNMPV3_RO_PASSWORD", "")
    if not password:
        print(json.dumps({"ok": False, "error": "AOS_PASSWORD env var is empty"}))
        return 2

    display_name = args.name or args.host
    fw_dir_override = Path(args.fw_dir) if args.fw_dir else None
    fw_base = Path(args.fw_base)
    reports_dir = Path(args.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    progress_log = reports_dir / f"{display_name}_aos6_upgrade_progress.log"
    transcript_log = reports_dir / f"{display_name}_aos6_transcript.log"

    result: dict[str, Any] = {"ok": False, "host": display_name, "ip": args.host, "mode": args.mode}
    client: paramiko.SSHClient | None = None
    try:
        global _RUN_START_TS, _RUN_EST_SEC, _RUN_LAST_PCT
        _RUN_START_TS = time.time()
        _RUN_EST_SEC = 0
        _RUN_LAST_PCT = 0
        check_paramiko_version()
        log_progress(progress_log, display_name, 0, f"Connecting SSH {args.host} ({args.mode})", force_pct=True)
        client = connect_ssh(args.host, args.user, password)
        chan = open_shell(client)
        log_progress(progress_log, display_name, 5, "Collecting pre-upgrade snapshot")
        pre_snap = collect_snapshot(chan, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=5)

        pf = evaluate_preflight(
            args.host,
            fw_dir_override,
            fw_base,
            args.target_version,
            args.min_free_bytes,
            args.force_uboot,
            args.force_fpga,
            pre_snap,
        )

        # Optional auto-cleanup of old *.log/*.pmd/*.tar and leftover upgrade kits if /flash is low
        if args.auto_cleanup_flash and args.mode == "upgrade" and pf["free_flash_bytes"] and pf["free_flash_bytes"] < args.min_free_bytes:
            log_progress(progress_log, display_name, 8, "Free flash low — cleaning old *.log, *.pmd, *.tar, and stale upgrade kits")
            for pattern in ("/flash/*.log", "/flash/*.pmd", "/flash/*.tar", "/flash/*.upgrade_kit", "/flash/*.bs", "/flash/*.bin"):
                try:
                    run_cmd(chan, f"rm {pattern}", timeout=20, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=8)
                except Exception:
                    pass
            pre_snap["freespace"] = run_cmd(chan, "freespace", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=8)
            pf = evaluate_preflight(
                args.host, fw_dir_override, fw_base, args.target_version, args.min_free_bytes,
                args.force_uboot, args.force_fpga, pre_snap,
            )

        fw_dir = Path(pf["fw_dir"])
        plat_images = tuple(pf["images"])
        plat_uboot = tuple(pf["uboot_files"])
        plat_fpga = pf["fpga_file"]

        result["preflight"] = pf
        baseline_path = reports_dir / f".pre_aos6_{display_name}.json"
        baseline_path.write_text(json.dumps({"preflight": pf, "snapshot": pre_snap}, indent=2))
        result["baseline_path"] = str(baseline_path)

        if not pf["preflight_ok"]:
            result["error"] = "; ".join(pf["errors"])
            log_progress(progress_log, display_name, 0, f"PRE-FLIGHT FAILED: {result['error']}")
            print(json.dumps(result))
            return 1

        # Quick read-only FTP login check during pre-flight (catches missing `aaa authentication ftp` early)
        ftp_ok, ftp_msg = check_ftp_login(args.host, args.user, password)
        pf["ftp_login_ok"] = ftp_ok
        if not ftp_ok:
            result["error"] = ftp_msg
            pf["errors"].append(ftp_msg)
            pf["preflight_ok"] = False
            log_progress(progress_log, display_name, 0, f"PRE-FLIGHT FAILED: {ftp_msg}")
            print(json.dumps(result))
            return 1

        _RUN_EST_SEC = estimate_total_seconds(
            pf["family"],
            pf["slot_count"],
            pf["uboot_needs_update"],
            pf["fpga_needs_update"],
        )
        eta_total = max(1, round(_RUN_EST_SEC / 60))
        log_progress(
            progress_log,
            display_name,
            5,
            f"Pre-flight passed ({pf['model']}, {pf['current_aos']}, stack={pf['slot_count']}, PoE={pf['poe_powered_count']}, NAC={pf['nac_users_count']}, est ~{eta_total}m)",
            eta_total_min=eta_total,
        )

        if args.mode == "preflight":
            result["ok"] = True
            result["message"] = "Read-only pre-flight passed; no changes made."
            print(json.dumps(result))
            return 0

        if pf["already_on_target"] and not args.force_upgrade:
            result["ok"] = True
            result["skipped"] = True
            result["message"] = f"Already running {args.target_version}; skipped upgrade."
            print(json.dumps(result))
            return 0

        certify_cmd = "copy working certified flash-synchro" if pf["is_stack"] else "copy working certified"
        # Fix milestone ordering: inspect /flash before deciding pre-save/certify
        ls_flash = run_cmd(chan, "ls /flash", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=3)
        ls_working = run_cmd(chan, "ls /flash/working", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=4)
        flash_sizes = parse_ls_sizes(ls_flash)
        working_sizes = parse_ls_sizes(ls_working)

        staged_images_present = all(
            working_sizes.get(f) == (fw_dir / f).stat().st_size
            for f in plat_images
            if (fw_dir / f).is_file()
        )
        if staged_images_present:
            log_progress(
                progress_log,
                display_name,
                5,
                "Target AOS images already staged in /flash/working — skipping pre-save/certify",
            )
        elif pf["is_working"] and (not pf["certified"] or not pf["synchronized"]):
            out_wm = run_cmd(chan, "write memory", timeout=60, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=6)
            check_cmd_error("write memory (pre)", out_wm)
            out_cert = run_cmd(chan, certify_cmd, timeout=180, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=8)
            check_cmd_error(certify_cmd + " (pre)", out_cert)

        all_targets: list[tuple[Path, str]] = []
        if pf["uboot_needs_update"]:
            for fname in plat_uboot:
                all_targets.append((fw_dir / fname, f"/flash/{fname}"))
        if pf["fpga_needs_update"]:
            all_targets.append((fw_dir / plat_fpga, f"/flash/{plat_fpga}"))
        for fname in plat_images:
            all_targets.append((fw_dir / fname, f"/flash/working/{fname}"))

        uploads: list[tuple[Path, str]] = []
        for local_path, remote_path in all_targets:
            expected_sz = local_path.stat().st_size
            table = working_sizes if remote_path.startswith("/flash/working/") else flash_sizes
            if table.get(local_path.name) == expected_sz:
                log_progress(progress_log, display_name, 24, f"Skip upload (size matches {expected_sz} bytes): {remote_path}")
            else:
                uploads.append((local_path, remote_path))

        if uploads:
            log_progress(progress_log, display_name, 25, f"Uploading {len(uploads)}/{len(all_targets)} files via binary FTP")
            transfer_files(
                args.host, args.user, password, uploads,
                log_path=progress_log, display_name=display_name, pct=25,
            )
            ls_flash = run_cmd(chan, "ls /flash", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=38)
            ls_working = run_cmd(chan, "ls /flash/working", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=39)
            flash_sizes = parse_ls_sizes(ls_flash)
            working_sizes = parse_ls_sizes(ls_working)
        else:
            log_progress(progress_log, display_name, 38, "All target files already present with matching sizes — skipping upload")

        for local_path, remote_path in all_targets:
            expected_sz = local_path.stat().st_size
            table = working_sizes if remote_path.startswith("/flash/working/") else flash_sizes
            actual_sz = table.get(local_path.name)
            if actual_sz != expected_sz:
                raise RuntimeError(
                    f"Size mismatch for {remote_path}: expected {expected_sz} bytes, switch has {actual_sz}"
                )
        log_progress(progress_log, display_name, 27, "All uploaded file sizes verified on switch", eta_total_min=eta_total)

        if pf["uboot_needs_update"]:
            log_progress(progress_log, display_name, 45, "Updating U-Boot and Miniboot on all slots (async — waiting for completion)")
            out_ub = run_cmd(chan, "update uboot all", timeout=120, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=45)
            check_cmd_error("update uboot all", out_ub)
            # AOS 6 executes update uboot/miniboot asynchronously; retry update miniboot if busy
            out_mb = ""
            for _mb_try in range(1, 13):
                time.sleep(15)
                out_mb = run_cmd(chan, "update miniboot all", timeout=120, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=48)
                if re.search(r"(?i)Long term command in progress", out_mb):
                    log_progress(progress_log, display_name, 48, f"U-Boot still writing in background (retry {_mb_try}/12); waiting 15s")
                    continue
                check_cmd_error("update miniboot all", out_mb)
                break
            else:
                raise RuntimeError(f"update miniboot all stayed blocked by long-term command: {out_mb}")
            time.sleep(20)
            result["uboot_update_output"] = {"uboot": out_ub, "miniboot": out_mb}

        if args.rollback_timeout < 0 or args.rollback_timeout > 15:
            raise ValueError(f"rollback-timeout must be 0-15 minutes (got {args.rollback_timeout})")
        reload_cmd = (
            f"reload working rollback-timeout {args.rollback_timeout}"
            if args.rollback_timeout > 0
            else "reload working no rollback-timeout"
        )
        log_progress(progress_log, display_name, 55, f"Initiating Reboot 1 ({reload_cmd})", eta_total_min=eta_total)
        reload_out = ""
        for _rel_try in range(1, 13):
            try:
                reload_out = run_cmd(chan, reload_cmd, timeout=30, confirm_y=True, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=55)
            except Exception:
                reload_out = ""
                break
            if re.search(r"(?i)Long term command in progress", reload_out):
                log_progress(progress_log, display_name, 55, f"Background uboot/miniboot still running (reload retry {_rel_try}/12); waiting 15s")
                time.sleep(15)
                continue
            if not reload_out.strip():
                log_progress(progress_log, display_name, 55, f"reload returned empty response (retry {_rel_try}/12) — reconnecting SSH")
                try:
                    client.close()
                except Exception:
                    pass
                time.sleep(10)
                try:
                    client = connect_ssh(args.host, args.user, password)
                    chan = open_shell(client)
                    continue
                except Exception:
                    # Port 22 already dropped -> switch IS rebooting!
                    break
            check_cmd_error(reload_cmd, reload_out)
            break
        else:
            raise RuntimeError(f"{reload_cmd} stayed blocked or returned empty output: {reload_out}")
        try:
            client.close()
        except Exception:
            pass
        client = None

        wait_for_port_down(args.host, 22, timeout=480, log_path=progress_log, display_name=display_name, pct=56, label="Reboot 1")
        if not wait_for_port(args.host, 22, delay=30, timeout=args.reboot_wait, log_path=progress_log, display_name=display_name, pct=60, label="Reboot 1"):
            raise RuntimeError(f"Switch {args.host} did not return on SSH port 22 within {args.reboot_wait}s after Reboot 1")
        time.sleep(args.settle_seconds)

        # Retry SSH connect in case port 22 flapped briefly during boot/shut down
        # Use a gentle 45s backoff so AOS 6 OpenSSH_5.0 never rate-limits the control node
        last_conn_err: Exception | None = None
        for _conn_try in range(1, 7):
            try:
                client = connect_ssh(args.host, args.user, password)
                chan = open_shell(client)
                last_conn_err = None
                break
            except Exception as exc:
                last_conn_err = exc
                log_progress(progress_log, display_name, 61, f"SSH reconnect attempt {_conn_try}/6 failed ({exc}); waiting 45s")
                wait_for_port(args.host, 22, delay=45, timeout=180, log_path=progress_log, display_name=display_name, pct=61, label="Reboot 1 retry")
        if last_conn_err is not None or client is None:
            raise RuntimeError(f"Could not reconnect SSH after Reboot 1: {last_conn_err}")

        # CRITICAL SAFETY GATE: Wait for ALL pre-upgrade stack slots to rejoin
        # BEFORE canceling the rollback timer or certifying! If a slot never rejoins,
        # abort WITHOUT running `reload cancel` so the switch rolls back automatically.
        if pf["is_stack"]:
            pre_cnt = pf["slot_count"]
            joined_cnt = 0
            for _attempt in range(18):
                try:
                    if chan.closed:
                        raise OSError("SSH channel closed")
                    post_ni_check = run_cmd(chan, "show ni", timeout=45, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=62)
                    if not post_ni_check.strip():
                        raise OSError("Empty show ni response")
                except Exception as exc:
                    log_progress(progress_log, display_name, 62, f"Stack check SSH hiccup ({exc}) — reconnecting")
                    try:
                        client.close()
                    except Exception:
                        pass
                    time.sleep(10)
                    client = connect_ssh(args.host, args.user, password)
                    chan = open_shell(client)
                    continue
                joined_cnt = len(parse_ni_slots(post_ni_check))
                log_progress(progress_log, display_name, 62, f"Stack check: {joined_cnt}/{pre_cnt} slots online")
                if joined_cnt >= pre_cnt:
                    break
                time.sleep(10)
            if joined_cnt < pre_cnt:
                raise RuntimeError(
                    f"CRITICAL STACK SAFETY STOP: only {joined_cnt}/{pre_cnt} slots online. "
                    "Leaving rollback timer active (NOT canceling reload, NOT certifying) so the stack rolls back automatically."
                )

        # Cancel safety rollback timer ONLY after all stack members are online
        if args.rollback_timeout > 0:
            rel_before = run_cmd(chan, "show reload", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=63)
            if re.search(r"(?<!No )(?:Rollback|Reboot)\s+Scheduled", rel_before, re.I):
                run_cmd(chan, "reload cancel", timeout=30, confirm_y=True, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=64)
                rel_after = run_cmd(chan, "show reload", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=65)
                if re.search(r"(?<!No )(?:Rollback|Reboot)\s+Scheduled", rel_after, re.I):
                    raise RuntimeError(f"CRITICAL: rollback timer still active after reload cancel:\n{rel_after}")
                log_progress(progress_log, display_name, 65, "Safety rollback timer canceled and verified cleared")

        post_sys = run_cmd(chan, "show system", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=66)
        post_micro = run_cmd(chan, "show microcode", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=68)
        if args.target_version not in post_sys:
            raise RuntimeError(f"Post-reboot RUNNING version in `show system` is not {args.target_version}:\n{post_sys}")
        for img in plat_images:
            if not re.search(rf"{re.escape(img)}\s+{re.escape(args.target_version)}", post_micro):
                raise RuntimeError(f"Post-reboot microcode check failed for {img}:\n{post_micro}")
        log_progress(progress_log, display_name, 75, f"Reboot 1 complete; verified running {args.target_version} via show system + show microcode", eta_total_min=eta_total)

        certify_timeout = 600 if pf["slot_count"] >= 3 else 480
        out_cert = ""
        for _cert_try in range(1, 3):
            out_cert = run_cmd(chan, certify_cmd, timeout=certify_timeout, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=75)
            if re.search(r"(?i)CVM response to CSM CERTIFY|Long term command in progress", out_cert) and _cert_try == 1:
                log_progress(progress_log, display_name, 75, "Certify/CVM busy — waiting 20s and retrying once")
                time.sleep(20)
                continue
            break
        try:
            check_cmd_error(certify_cmd, out_cert)
        except RuntimeError as cert_exc:
            if pf["is_stack"]:
                try:
                    topo_diag = run_cmd(chan, "show stack topology", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=75)
                    raise RuntimeError(f"{cert_exc}\nStack topology:\n{topo_diag.strip()[:500]}") from cert_exc
                except RuntimeError:
                    raise
                except Exception:
                    pass
            raise
        time.sleep(15)
        post_dir = ""
        for _cd_try in range(1, 4):
            post_dir = run_cmd(chan, "show running-directory", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=78)
            if "CERTIFIED" in post_dir:
                break
            if not post_dir.strip():
                log_progress(progress_log, display_name, 78, f"show running-directory returned empty (retry {_cd_try}/3) — reconnecting SSH")
                try:
                    client.close()
                except Exception:
                    pass
                reconnected = False
                for _rc_try in range(1, 4):
                    time.sleep(20)
                    try:
                        client = connect_ssh(args.host, args.user, password)
                        chan = open_shell(client)
                        reconnected = True
                        break
                    except Exception as exc:
                        log_progress(progress_log, display_name, 78, f"post-certify SSH reconnect {_rc_try}/3 failed ({exc}); retrying")
                if not reconnected:
                    raise RuntimeError("Unable to reconnect SSH after post-certify show running-directory timeout")
            else:
                time.sleep(10)
        if "CERTIFIED" not in post_dir:
            raise RuntimeError(f"Switch did not reach CERTIFIED state:\n{post_dir}")
        log_progress(progress_log, display_name, 88, "Certified working -> certified", eta_total_min=eta_total)

        if pf["fpga_needs_update"]:
            fpga_cmd = "update fpga ni all" if pf["is_stack"] else "update fpga cmm"
            log_progress(progress_log, display_name, 85, f"Updating CPLD/FPGA ({fpga_cmd}); switch will auto-reboot")
            try:
                out_fpga = run_cmd(chan, fpga_cmd, timeout=180, confirm_y=True, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=85)
                result["fpga_update_output"] = out_fpga
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass
            client = None

            wait_for_port_down(args.host, 22, timeout=180, log_path=progress_log, display_name=display_name, pct=87, label="Reboot 2 (FPGA)")
            if not wait_for_port(args.host, 22, delay=45, timeout=args.reboot_wait, log_path=progress_log, display_name=display_name, pct=90, label="Reboot 2 (FPGA)"):
                raise RuntimeError(f"Switch {args.host} did not return after CPLD/FPGA reboot within {args.reboot_wait}s")
            time.sleep(args.settle_seconds)
            last_fpga_err: Exception | None = None
            for attempt in range(1, 6):
                try:
                    client = connect_ssh(args.host, args.user, password)
                    chan = open_shell(client)
                    break
                except Exception as exc:
                    last_fpga_err = exc
                    log_progress(progress_log, display_name, 90, f"Reboot 2 SSH reconnect attempt {attempt}/5 failed: {exc}")
                    time.sleep(15)
            else:
                raise RuntimeError(f"Could not reconnect SSH after Reboot 2 (FPGA): {last_fpga_err}")

        # Clean up only temporary upgrade files that actually exist in /flash
        flash_now = parse_ls_sizes(run_cmd(chan, "ls /flash", timeout=30, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=91))
        for fname in [plat_fpga] + list(plat_uboot):
            if fname in flash_now:
                try:
                    run_cmd(chan, f"rm /flash/{fname}", timeout=20, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=92)
                except Exception:
                    pass

        if args.telemetry_settle > 0:
            log_progress(progress_log, display_name, 93, f"Settling telemetry for {args.telemetry_settle}s before post-upgrade report")
            time.sleep(args.telemetry_settle)

        # Optional silent-device remediation via existing aos6_silent_ports.py
        silent_summary = "disabled"
        if args.auto_fix_silent:
            helper = Path(__file__).resolve().parent / "aos6_silent_ports.py"
            if helper.is_file():
                log_progress(progress_log, display_name, 94, "Running silent-device remediation (aos6_silent_ports.py)")
                sproc = subprocess.run(
                    [sys.executable, str(helper), "--host", args.host, "--user", args.user, "--mode", "apply"],
                    env={**os.environ, "AOS_PASSWORD": password},
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
                silent_summary = "ran (ok)" if sproc.returncode == 0 else f"failed (rc={sproc.returncode})"
                result["silent_remediation_rc"] = sproc.returncode
            else:
                silent_summary = "helper missing"

        # SNMPv3 read-only reachability check
        snmp_ok, snmp_rc = run_snmpv3_check(args.host, snmp_password, snmp_user=args.snmp_user)
        snmp_str = "OK" if snmp_ok else (f"skipped (no password)" if snmp_rc == -1 else f"FAILED (rc={snmp_rc})")

        post_snap = collect_snapshot(chan, log_path=progress_log, transcript_path=transcript_log, host=display_name, pct=96)
        post_slots = parse_ni_slots(post_snap["show_ni"])
        post_hw = parse_hw_info(post_snap["show_hardware_info"])

        pre_up, pre_down, pre_speeds = parse_interfaces_status(pre_snap["show_interfaces_status"])
        post_up, post_down, post_speeds = parse_interfaces_status(post_snap["show_interfaces_status"])
        ports_went_down = sorted(set(pre_up) - set(post_up))
        ports_came_up = sorted(set(post_up) - set(pre_up))

        pre_poe = parse_poe_powered_ports(pre_snap.get("show_lanpower", []))
        post_poe = parse_poe_powered_ports(post_snap.get("show_lanpower", []))
        poe_lost = sorted(set(pre_poe) - set(post_poe))
        poe_new = sorted(set(post_poe) - set(pre_poe))

        pre_mac_cnt, pre_mac_rows = parse_mac_entries(pre_snap["show_mac_address_table"])
        post_mac_cnt, post_mac_rows = parse_mac_entries(post_snap["show_mac_address_table"])
        mac_missing = sorted(set(pre_mac_rows) - set(post_mac_rows))
        mac_added = sorted(set(post_mac_rows) - set(pre_mac_rows))
        mac_missing_access = [r for r in mac_missing if "| 0/" not in r]
        mac_missing_uplink = [r for r in mac_missing if "| 0/" in r]
        mac_added_access = [r for r in mac_added if "| 0/" not in r]
        mac_added_uplink = [r for r in mac_added if "| 0/" in r]

        pre_nac = parse_nac_entries(pre_snap["show_8021x_users"], pre_snap.get("show_aaa_users", ""))
        post_nac = parse_nac_entries(post_snap["show_8021x_users"], post_snap.get("show_aaa_users", ""))
        nac_missing = sorted(set(pre_nac) - set(post_nac))
        nac_added = sorted(set(post_nac) - set(pre_nac))

        pre_slot_ids = [str(s["slot"]) for s in pf["slots"]]
        post_slot_ids = [str(s["slot"]) for s in post_slots]

        post_aos = parse_aos_version(post_snap['show_system'], post_snap['show_microcode'])
        post_uboot_list = [s['uboot_miniboot'] for s in post_slots] or [post_hw.get('miniboot')]
        post_fpga_list = [s['fpga'] for s in post_slots] or [post_hw.get('fpga')]
        report_lines = [
            f"{display_name} — BEFORE VS. AFTER REPORT",
            "├── Hardware & Software",
            f"│   ├── Model         : {pf['model']}",
            f"│   ├── AOS           : {pf['current_aos']} -> {post_aos}",
            f"│   ├── U-Boot        : {pf['current_uboot_miniboot']} -> {post_uboot_list} (updated={pf['uboot_needs_update']})",
            f"│   ├── FPGA / CPLD   : {pf['current_fpga']} -> {post_fpga_list} (updated={pf['fpga_needs_update']})",
            f"│   └── Stack Members : Before = {len(pre_slot_ids)} ({','.join(pre_slot_ids)}) -> After = {len(post_slot_ids)} ({','.join(post_slot_ids)})",
            "├── Interfaces & Speeds",
            f"│   ├── UP / DOWN     : Before {len(pre_up)} UP / {pre_down} DOWN -> After {len(post_up)} UP / {post_down} DOWN",
            f"│   ├── Before Speeds : 10M={pre_speeds['10']}, 100M={pre_speeds['100']}, 1G={pre_speeds['1000']}, 10G={pre_speeds['10000']}",
            f"│   └── After Speeds  : 10M={post_speeds['10']}, 100M={post_speeds['100']}, 1G={post_speeds['1000']}, 10G={post_speeds['10000']}",
            "├── PoE",
            f"│   ├── Powered       : Before = {len(pre_poe)} -> After = {len(post_poe)}",
            f"│   ├── PoE Lost      : {len(poe_lost)} ({', '.join(poe_lost) if poe_lost else 'none'})",
            f"│   └── PoE New       : {len(poe_new)} ({', '.join(poe_new) if poe_new else 'none'})",
            "├── MAC & NAC",
            f"│   ├── MAC Addresses : Before = {pre_mac_cnt} -> After = {post_mac_cnt} (Missing: {len(mac_missing)}, New/Changed: {len(mac_added)})",
            f"│   └── UNP/NAC Users : Before = {len(pre_nac)} -> After = {len(post_nac)} (Missing: {len(nac_missing)}, New/Changed: {len(nac_added)})",
            "├── Post-Checks",
            f"│   ├── SNMPv3 Check  : {snmp_str}",
            f"│   └── Silent-Ports  : {silent_summary}",
            "└── Diffs",
            "------------------------------------------------------------------------",
            f"DIFF - PORTS DOWN AFTER UPGRADE ({len(ports_went_down)}):",
        ]
        report_lines += [f"  - {p}" for p in ports_went_down] or ["  (none)"]
        report_lines.append(f"DIFF - PORTS UP AFTER UPGRADE ({len(ports_came_up)}):")
        report_lines += [f"  + {p}" for p in ports_came_up] or ["  (none)"]
        report_lines += [
            "------------------------------------------------------------------------",
            f"DIFF - ACCESS-PORT MAC MISSING AFTER UPGRADE ({len(mac_missing_access)}):",
        ]
        report_lines += [f"  - {r}" for r in mac_missing_access] or ["  (none)"]
        report_lines.append(f"DIFF - ACCESS-PORT MAC NEW OR CHANGED AFTER UPGRADE ({len(mac_added_access)}):")
        report_lines += [f"  + {r}" for r in mac_added_access] or ["  (none)"]
        report_lines += [
            f"DIFF - UPLINK/WLAN (0/x) MAC MISSING ({len(mac_missing_uplink)}) | New/Changed ({len(mac_added_uplink)}) — counts only",
            "------------------------------------------------------------------------",
            f"DIFF - UNP/NAC MISSING AFTER UPGRADE ({len(nac_missing)}):",
        ]
        report_lines += [f"  - {r}" for r in nac_missing] or ["  (none)"]
        report_lines.append(f"DIFF - UNP/NAC NEW OR CHANGED AFTER UPGRADE ({len(nac_added)}):")
        report_lines += [f"  + {r}" for r in nac_added] or ["  (none)"]
        report_lines += [
            "------------------------------------------------------------------------",
            f"BEFORE MAC TABLE ({pre_mac_cnt}):",
        ]
        report_lines += [f"  {r}" for r in pre_mac_rows] or ["  (none)"]
        report_lines += [
            "------------------------------------------------------------------------",
            f"AFTER MAC TABLE ({post_mac_cnt}):",
        ]
        report_lines += [f"  {r}" for r in post_mac_rows] or ["  (none)"]
        report_lines += [
            "------------------------------------------------------------------------",
            f"BEFORE UNP/NAC CLIENTS ({len(pre_nac)}):",
        ]
        report_lines += [f"  {r}" for r in pre_nac] or ["  (none)"]
        report_lines += [
            "------------------------------------------------------------------------",
            f"AFTER UNP/NAC CLIENTS ({len(post_nac)}):",
        ]
        report_lines += [f"  {r}" for r in post_nac] or ["  (none)"]
        report_lines.append("========================================================================")

        report_path = reports_dir / f"{display_name}.txt"
        report_text = "\n".join(report_lines) + "\n"
        report_path.write_text(report_text)
        log_progress(progress_log, display_name, 100, f"Upgrade complete on {args.target_version}; report saved to {report_path}")
        try:
            with progress_log.open("a", encoding="utf-8") as fh:
                fh.write(report_text)
        except OSError:
            pass

        result["ok"] = True
        result["report_path"] = str(report_path)
        result["report"] = report_lines
        result["ports_went_down"] = ports_went_down
        result["ports_came_up"] = ports_came_up
        result["poe_lost"] = poe_lost
        result["poe_new"] = poe_new
        print(json.dumps(result))
        return 0
    except Exception as exc:
        err_msg = str(exc)
        if "p must be exactly 1024" in err_msg:
            err_msg = (
                "Legacy AOS 6 (< 6.7.x) SSH key rejected by Paramiko (<1024-bit DH key). "
                "Upgrade manually via binary FTP + console/PuTTY."
            )
        result["error"] = err_msg
        log_progress(progress_log, display_name, 0, f"FAILED: {err_msg}")
        print(json.dumps(result))
        return 1
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
