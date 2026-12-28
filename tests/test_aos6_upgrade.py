#!/usr/bin/env python3
"""Unit tests for ALE OmniSwitch AOS 6 upgrade automation."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_platform_detection_and_requirements():
    mod = load_module("aos6_upgrade", SCRIPTS / "aos6_upgrade.py")
    assert mod.detect_platform_family("OS6450-P10") == "OS6450"
    assert mod.detect_platform_family("OS6350-P24") == "OS6350"
    assert mod.detect_platform_family("OS6850E-P48X") == "UNKNOWN"
    assert mod.get_requirements("OS6450-P10") == ("6.7.1.54.R02", 11)
    assert mod.get_requirements("OS6350-P24") == ("6.7.1.69.R01", 12)


def test_hw_rev03_os6450_p10_fpga_rev6_satisfied(tmp_path: Path):
    mod = load_module("aos6_upgrade_fpga", SCRIPTS / "aos6_upgrade.py")
    fw_dir = tmp_path / "os6450" / "6.7.2.222_R08"
    fw_dir.mkdir(parents=True)
    for fname in ("KFbase.img", "KFeni.img", "KFos.img", "KFsecu.img"):
        (fw_dir / fname).write_bytes(b"img")

    snap = {
        "show_system": "Alcatel-Lucent OS6450-P10 6.7.2.222.R08 GA\nAvailable (bytes): 35000000",
        "show_microcode": "KFbase.img 6.7.2.222.R08",
        "show_running_directory": "Running configuration : WORKING\nCERTIFIED\nSYNCHRONIZED",
        "show_ni": (
            "Module in slot 1\n"
            "  Model Name:                    OS6450-P10,\n"
            "  Hardware Revision:             03,\n"
            "  Operational Status:            UP,\n"
            "  UBOOT-miniboot Version :       6.7.2.221.R08,\n"
            "  FPGA - Physical 1:             6/0\n"
        ),
        "show_hardware_info": "Miniboot Version : 6.7.2.221.R08\nFPGA Revision Register : 6",
        "freespace": "35000000 bytes free",
        "show_interfaces_status": "1/1 Enable 1000 Full NA Auto Auto NA -",
        "show_mac_address_table": "",
        "show_8021x_users": "",
        "show_aaa_users": "",
        "show_lanpower": [],
    }
    pf = mod.evaluate_preflight(
        host="192.0.2.11",
        fw_dir=fw_dir,
        fw_base=tmp_path,
        target_version="6.7.2.222.R08",
        min_free_bytes=20971520,
        force_uboot=False,
        force_fpga=False,
        snap=snap,
    )
    assert pf["preflight_ok"] is True
    assert pf["min_cpld_required"] == 6
    assert pf["fpga_needs_update"] is False
    assert pf["uboot_needs_update"] is False


def test_wave_planner_leaf_first():
    pw = load_module("plan_waves", SCRIPTS / "plan_waves.py")
    nodes = ["sw-core", "sw-dist", "sw-leaf-a", "sw-leaf-b", "sw-standalone"]
    parent_of = {
        "sw-leaf-a": "sw-dist",
        "sw-leaf-b": "sw-dist",
        "sw-dist": "sw-core",
    }
    waves = pw.compute_waves(nodes, parent_of)
    assert waves == [
        ["sw-leaf-a", "sw-leaf-b", "sw-standalone"],
        ["sw-dist"],
        ["sw-core"],
    ]


def test_summarize_reports_parser(tmp_path: Path):
    sr = load_module("summarize_reports", SCRIPTS / "summarize_reports.py")
    rep = tmp_path / "sw-access-01.txt"
    rep.write_text(
        "BEFORE VS. AFTER REPORT: sw-access-01\n"
        "Stack Members : Before = 2 | After = 2\n"
        "Interfaces    : Before UP = 10, DOWN = 2 | After UP = 8, DOWN = 4\n"
        "PoE Powered   : Before = 4 | After = 4\n"
        "PoE Lost      : 0 (none)\n"
        "PoE New       : 0 (none)\n"
        "DIFF - PORTS DOWN AFTER UPGRADE (2):\n"
        "  - 1/29\n"
        "  - 2/47\n"
        "DIFF - PORTS UP AFTER UPGRADE (0):\n"
        "  (none)\n",
        encoding="utf-8",
    )
    parsed = sr.parse_report(rep)
    assert parsed["vc_before"] == "2"
    assert parsed["vc_after"] == "2"
    assert parsed["poe_lost_count"] == 0
    assert parsed["ports_down"] == ["1/29", "2/47"]


def test_parse_mac_entries_keeps_interface_for_uplink_filter():
    mod = load_module("aos6_upgrade_mac", SCRIPTS / "aos6_upgrade.py")
    sample = (
        "   Vlan      Mac Address          Type       Protocol    Operation    Interface \n"
        "  ------+-------------------+--------------+-----------+------------+-----------\n"
        "    10    02:00:00:00:00:01        learned         800      bridging      1/2  \n"
        "   100    02:00:00:00:00:02        learned         ---      bridging      0/1  \n"
        "Total number of Valid MAC addresses above = 2\n"
    )
    cnt, rows = mod.parse_mac_entries(sample)
    assert cnt == 2
    assert rows == [
        "VLAN | 10 | 02:00:00:00:00:01 | learned | bridging | 1/2",
        "VLAN | 100 | 02:00:00:00:00:02 | learned | bridging | 0/1",
    ]
    assert [r for r in rows if "| 0/" not in r] == [rows[0]]
    assert [r for r in rows if "| 0/" in r] == [rows[1]]


def test_ale_version_tuple_release_train_ordering():
    mod = load_module("aos6_upgrade_ver", SCRIPTS / "aos6_upgrade.py")
    assert mod.parse_version_tuple("6.7.1.54.R02") > mod.parse_version_tuple("6.7.1.69.R01")
    assert mod.parse_version_tuple("6.7.2.221.R08") > mod.parse_version_tuple("6.7.1.54.R02")
    assert mod.parse_version_tuple("6.6.3.259.R01") < mod.parse_version_tuple("6.7.1.54.R02")
    assert mod.parse_version_tuple("8.10.105.R04") > mod.parse_version_tuple("8.10.115.R01")
    assert mod.parse_version_tuple("8.11.114.R01") > mod.parse_version_tuple("8.10.105.R04")


def test_parse_nac_entries_deduplicates_zero_padded_ports():
    mod = load_module("aos6_upgrade_nac", SCRIPTS / "aos6_upgrade.py")
    show_1x = " 02/09   02:00:00:00:00:03   Authenticated   Example-UNP-Profile\n"
    show_aaa = " 2/9     02:00:00:00:00:03   host/WORKSTATION01   100\n"
    entries = mod.parse_nac_entries(show_1x, show_aaa)
    assert len(entries) == 1
    assert entries[0] == "2/9 | 02:00:00:00:00:03 | host/WORKSTATION01 | 100"


def test_summarize_reports_parses_tree_format_aos6(tmp_path: Path):
    sr = load_module("summarize_reports_tree", SCRIPTS / "summarize_reports.py")
    rep = tmp_path / "sw-edge-02.txt"
    rep.write_text(
        "sw-edge-02 — BEFORE VS. AFTER REPORT\n"
        "├── Hardware & Software\n"
        "│   ├── Model         : OS6350-P24\n"
        "│   └── Stack Members : Before = 2 (1,2) -> After = 2 (1,2)\n"
        "├── Interfaces & Speeds\n"
        "│   └── UP / DOWN     : Before 12 UP / 38 DOWN -> After 11 UP / 39 DOWN\n"
        "├── PoE\n"
        "│   ├── Powered       : Before = 4 -> After = 3\n"
        "│   ├── PoE Lost      : 1 (2/5)\n"
        "│   └── PoE New       : 0 (none)\n"
        "├── MAC & NAC\n"
        "│   ├── MAC Addresses : Before = 78 -> After = 81 (Missing: 2, New/Changed: 5)\n"
        "│   └── UNP/NAC Users : Before = 6 -> After = 5 (Missing: 1, New/Changed: 0)\n"
        "├── Post-Checks\n"
        "│   └── SNMPv3 Check  : OK\n"
        "└── Diffs\n"
        "DIFF - PORTS DOWN AFTER UPGRADE (1):\n"
        "  - 2/5\n",
        encoding="utf-8",
    )
    parsed = sr.parse_report(rep)
    assert parsed["vc_before"] == "2"
    assert parsed["vc_after"] == "2"
    assert parsed["if_before_up"] == "12"
    assert parsed["if_after_up"] == "11"
    assert parsed["if_before_down"] == "38"
    assert parsed["if_after_down"] == "39"
    assert parsed["poe_before"] == "4"
    assert parsed["poe_after"] == "3"
    assert parsed["poe_lost_ports"] == ["2/5"]
    assert parsed["mac_missing"] == "2"
    assert parsed["mac_added"] == "5"
    assert parsed["unp_before"] == "6"
    assert parsed["unp_after"] == "5"
    assert parsed["unp_missing"] == "1"
    assert parsed["ports_down"] == ["2/5"]
    assert parsed["snmp"] == "OK"


def test_empirical_duration_estimator_and_progress_parser(tmp_path: Path):
    mod = load_module("aos6_upgrade_eta", SCRIPTS / "aos6_upgrade.py")
    sr = load_module("summarize_reports_prog", SCRIPTS / "summarize_reports.py")

    # Duration scales realistically with model, stack size, U-Boot, and FPGA
    d6450_1 = mod.estimate_total_seconds("OS6450", 1, False, False)
    d6450_3 = mod.estimate_total_seconds("OS6450", 3, False, False)
    d6450_fpga = mod.estimate_total_seconds("OS6450", 1, False, True)
    d6350_2_ub = mod.estimate_total_seconds("OS6350", 2, True, False)
    assert 600 <= d6450_1 <= 750
    assert d6450_3 > d6450_1 + 200
    assert d6450_fpga > d6450_1 + 400
    assert d6350_2_ub > d6450_1 + 350

    # Progress log parser supports both bar format and legacy [pct%] format
    plog = tmp_path / "sw-edge-01_aos6_upgrade_progress.log"
    plog.write_text(
        "2026-12-28 18:30:12 [##########----------]  52% | Elapsed 08m10s | ETA ~07m20s | sw-edge-01 | Rebooting\n",
        encoding="utf-8",
    )
    prog = sr.parse_progress(plog)
    assert prog["pct"] == 52
    assert prog["msg"] == "Rebooting"
