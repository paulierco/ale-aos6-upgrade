#!/usr/bin/env python3
"""
Plan/apply silent-device NAC/802.1X configuration on AOS 6 OmniSwitch ports.

Per target port (802.1x/NAC-enabled, not already silent):
  802.1x <port> direction in port-control auto quiet-period 60 tx-period 30 \
      supp-timeout 30 server-timeout 30 max-req 2 re-authperiod 43200 reauthentication
  802.1x <port> supplicant policy authentication pass group-mobility default-vlan fail mac-authentication
  vlan <data_vlan> port default <port>

Optional (wiki workaround for AOS < 6.7.2.122.R08):
  802.1x <port> supplicant bypass enable
  802.1x <port> non-supplicant allow-eap noauth

Default mode is `plan` (read-only). Use `--mode apply` to push changes.
Output is a single JSON document on stdout. Password is read from AOS_PASSWORD env var.
Raw before/after snapshots and a diff report are written to reports/ on localhost.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
import paramiko


def natural_key(port):
    a, b = port.split("/")[:2]
    return (int(a), int(b))


def norm_port(port):
    return "/".join(str(int(x)) for x in port.split("/"))


def parse_aaa_users(txt):
    """Parse `show aaa-device all-users` table into list of dicts."""
    rows = []
    mac_re = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
    for line in (txt or "").splitlines():
        toks = line.split()
        if len(toks) < 8:
            continue
        if not re.match(r"^\d+/\d+$", toks[0]):
            continue
        if not mac_re.match(toks[1]):
            continue
        rows.append(
            {
                "port": norm_port(toks[0]),
                "mac": toks[1].lower(),
                "user": toks[2],
                "vlan": toks[3],
                "addr_mode": toks[4],
                "ip": toks[5],
                "auth_type": toks[6],
                "result": toks[7],
                "profile": toks[8] if len(toks) > 8 else "",
                "policy": toks[9] if len(toks) > 9 else "",
            }
        )
    return rows


def parse_dot1x_users(txt):
    rows = []
    mac_re = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
    for line in (txt or "").splitlines():
        toks = line.split()
        if len(toks) < 6:
            continue
        if not re.match(r"^\d+/\d+$", toks[0]):
            continue
        if not mac_re.match(toks[1]):
            continue
        # slot port, MAC, VLAN, HIC Status (may have spaces? usually 2 tokens),
        # Dynamic UNP, User Name; use regex from start to capture port/mac/vlan/rest
        m = re.match(
            r"^\s*(\d+/\d+)\s+([0-9a-fA-F:]{17})\s+(\d+)\s+(.*)$",
            line,
        )
        if not m:
            continue
        rest = m.group(4).strip()
        rows.append(
            {
                "port": norm_port(m.group(1)),
                "mac": m.group(2).lower(),
                "vlan": m.group(3),
                "raw": rest,
            }
        )
    return rows


def parse_mac_table(txt):
    rows = []
    mac_re = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
    for line in (txt or "").splitlines():
        toks = line.split()
        if len(toks) < 6:
            continue
        if not re.match(r"^\d+$", toks[0]):
            continue
        if not mac_re.match(toks[1]):
            continue
        if not re.match(r"^\d+/\d+$", toks[-1]):
            continue
        rows.append(
            {
                "vlan": toks[0],
                "mac": toks[1].lower(),
                "type": toks[2],
                "port": norm_port(toks[-1]),
            }
        )
    return rows


def ping_target(target, count=2, timeout=2):
    try:
        r = subprocess.run(
            ["ping", "-c", str(count), "-W", str(timeout), target],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return r.returncode == 0
    except Exception:
        return False


def parse_config(version_out, aaa_out, vlan_out, data_vlan_override="", legacy_bypass=False):
    m_ver = re.search(r"\b(\d+\.\d+\.\d+\.\d+\.R\d+)\b", version_out or "")
    version = m_ver.group(1) if m_ver else "UNKNOWN"
    m_model = re.search(r"\b(OS\d{4}[A-Z]?-\S+)\b", version_out or "")
    model = m_model.group(1).rstrip(",") if m_model else "UNKNOWN"

    directions = {}
    for m in re.finditer(r"(?m)^802\.1x (\d+/\d+) direction (\S+)", aaa_out or ""):
        directions[m.group(1)] = m.group(2)

    fail_mac = set(
        re.findall(
            r"(?m)^802\.1x (\d+/\d+) supplicant policy .*fail mac-authentication",
            aaa_out or "",
        )
    )
    supp_bypass = set(
        re.findall(r"(?m)^802\.1x (\d+/\d+) supplicant bypass enable\b", aaa_out or "")
    )
    allow_eap_noauth = set(
        re.findall(r"(?m)^802\.1x (\d+/\d+) non-supplicant allow-eap noauth\b", aaa_out or "")
    )

    m_trusted = re.search(
        r'(?im)^aaa user-network-profile name "Trusted" vlan (\d+)', aaa_out or ""
    )
    trusted_vlan = m_trusted.group(1) if m_trusted else ""

    mobile_ports = set(re.findall(r"(?m)^vlan port mobile (\S+)", vlan_out or ""))
    port_default_vlans = {}
    for m in re.finditer(r"(?m)^vlan (\d+) port default (\S+)", vlan_out or ""):
        port_default_vlans.setdefault(m.group(2), set()).add(m.group(1))

    data_vlan = ""
    if (data_vlan_override or "").strip():
        data_vlan = data_vlan_override.strip()
    else:
        silent_existing = [p for p, d in directions.items() if d == "in"]
        langs = []
        for p in silent_existing:
            langs.extend(sorted(port_default_vlans.get(p, set())))
        if langs:
            data_vlan = max(set(langs), key=langs.count)
        elif trusted_vlan:
            data_vlan = trusted_vlan
        elif port_default_vlans:
            allv = [v for vs in port_default_vlans.values() for v in vs]
            data_vlan = max(set(allv), key=allv.count)
        else:
            data_vlan = "5"

    nac_ports = mobile_ports | set(directions.keys())

    def is_compliant(p):
        if p not in nac_ports:
            return False
        if directions.get(p) != "in":
            return False
        if p not in fail_mac:
            return False
        if data_vlan not in port_default_vlans.get(p, set()):
            return False
        if legacy_bypass:
            if p not in supp_bypass or p not in allow_eap_noauth:
                return False
        return True

    compliant_ports = sorted([p for p in nac_ports if is_compliant(p)], key=natural_key)
    target_ports = sorted([p for p in nac_ports if not is_compliant(p)], key=natural_key)

    return {
        "model": model,
        "version": version,
        "data_vlan": data_vlan,
        "trusted_vlan": trusted_vlan,
        "nac_ports": sorted(nac_ports, key=natural_key),
        "directions": directions,
        "fail_mac_ports": sorted(fail_mac, key=natural_key),
        "port_default_vlans": {p: sorted(v) for p, v in port_default_vlans.items()},
        "compliant_ports": compliant_ports,
        "target_ports": target_ports,
        "legacy_bypass": bool(legacy_bypass),
    }


def build_commands(target_ports, data_vlan, legacy_bypass=False):
    cmds = []
    for p in target_ports:
        cmds.append(
            f"802.1x {p} direction in port-control auto quiet-period 60 tx-period 30 "
            f"supp-timeout 30 server-timeout 30 max-req 2 re-authperiod 43200 reauthentication"
        )
        cmds.append(
            f"802.1x {p} supplicant policy authentication pass group-mobility "
            f"default-vlan fail mac-authentication"
        )
        cmds.append(f"vlan {data_vlan} port default {p}")
        if legacy_bypass:
            cmds.append(f"802.1x {p} supplicant bypass enable")
            cmds.append(f"802.1x {p} non-supplicant allow-eap noauth")
    return cmds


def summarize_auth(rows):
    passed = [r for r in rows if r.get("result") == "Pass"]
    non_pass = [r for r in rows if r.get("result") != "Pass"]
    return {
        "total": len(rows),
        "pass": len(passed),
        "non_pass": non_pass,
        "pass_list": passed,
    }


def auth_key(r):
    return (r.get("port", ""), r.get("mac", "").lower(), r.get("user", ""))


def mac_key(r):
    return r.get("mac", "").lower()


def diff_auth(before_rows, after_rows):
    b_pass = [r for r in before_rows if r.get("result") == "Pass"]
    a_pass = [r for r in after_rows if r.get("result") == "Pass"]
    bkeys = {auth_key(r): r for r in b_pass}
    akeys = {auth_key(r): r for r in a_pass}
    missing = [bkeys[k] for k in bkeys if k not in akeys]
    new = [akeys[k] for k in akeys if k not in bkeys]
    # Also include after rows that are non-Pass (blocked/unauthenticated)
    unauthenticated_after = [r for r in after_rows if r.get("result") != "Pass"]
    return missing, new, unauthenticated_after


def diff_macs(before_rows, after_rows):
    b = {r["mac"]: r for r in before_rows}
    a = {r["mac"]: r for r in after_rows}
    missing = [b[m] for m in b if m not in a]
    new = [a[m] for m in a if m not in b]
    return missing, new


def write_report(report_dir, host, tag, content):
    p = Path(report_dir)
    p.mkdir(parents=True, exist_ok=True)
    path = p / f"{host}_aos6_{tag}.txt"
    path.write_text(content)
    return str(path)


def format_auth_lines(rows):
    lines = []
    for r in rows:
        lines.append(
            f"{r['port']:<6} | {r['mac']} | {r['user']:<40} | VLAN {r['vlan']:<4} | "
            f"{r['auth_type']:<3} | {r['result']}"
        )
    return lines


def format_mac_lines(rows):
    lines = []
    for r in rows:
        lines.append(f"{r['vlan']:<4} | {r['mac']} | {r['type']:<8} | {r['port']}")
    return lines


def compute_ping_targets(missing_rows, unauthenticated_rows, extra_ips):
    targets = []
    seen = set()

    def add(port, mac, user, auth_type, target, kind):
        key = (target or "", port, mac)
        if key in seen:
            return
        seen.add(key)
        targets.append(
            {
                "port": port,
                "mac": mac,
                "user": user,
                "auth_type": auth_type,
                "target": target,
                "kind": kind,
            }
        )

    for r in list(missing_rows) + list(unauthenticated_rows):
        user = r.get("user", "")
        ip = (r.get("ip") or "").strip()
        if user.startswith("host/") and len(user) > 5:
            add(r["port"], r["mac"], user, r["auth_type"], user.split("/", 1)[1], "fqdn")
        elif ip and ip != "-":
            add(r["port"], r["mac"], user, r["auth_type"], ip, "ip")
        else:
            add(r["port"], r["mac"], user, r["auth_type"], None, "no-ip-or-hostname")
    for ip in extra_ips:
        add("", "", "extra-ip", "", ip, "ip")
    return targets


PROMPT_RE = re.compile(r"[^\r\n]*[>#]\s*$")


def connect_ssh(host, user, password, port=22, retries=6, retry_delay=10):
    last_err = None
    for attempt in range(retries):
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            c.connect(
                host,
                port=port,
                username=user,
                password=password,
                timeout=30,
                banner_timeout=30,
                auth_timeout=30,
                look_for_keys=False,
                allow_agent=False,
            )
            return c
        except Exception as exc:
            last_err = exc
            try:
                c.close()
            except Exception:
                pass
            if attempt < retries - 1:
                time.sleep(retry_delay)
    raise RuntimeError(f"SSH connect failed to {host}: {last_err}")


def _has_prompt(buf_text):
    lines = [l for l in buf_text.replace("\r", "").splitlines() if l.strip()]
    if not lines:
        return False
    return bool(PROMPT_RE.search(lines[-1]))


def read_until_prompt(sh, timeout=45):
    buf = ""
    end = time.time() + timeout
    while time.time() < end:
        if sh.recv_ready():
            chunk = sh.recv(65535).decode(errors="ignore")
            buf += chunk
            norm = buf.replace("\r", "")
            if "--More--" in norm or "--More--" in chunk:
                try:
                    sh.send(" ")
                except Exception:
                    pass
                buf = buf.replace("--More--", "")
                continue
            if _has_prompt(norm):
                time.sleep(0.3)
                while sh.recv_ready():
                    buf += sh.recv(65535).decode(errors="ignore")
                return buf
        elif sh.closed or sh.exit_status_ready():
            return buf
        else:
            time.sleep(0.15)
    return buf


def clean_cmd_output(raw, cmd):
    txt = raw.replace("\r", "")
    lines = txt.splitlines()
    for i, l in enumerate(lines):
        if l.strip():
            if l.strip() == cmd.strip() or l.strip().endswith(cmd.strip()):
                lines = lines[:i] + lines[i + 1 :]
            break
    while lines and (not lines[-1].strip() or PROMPT_RE.search(lines[-1])):
        lines.pop()
    return "\n".join(lines).strip()


def run_cmd(sh, cmd, timeout=45):
    sh.send(cmd + "\n")
    raw = read_until_prompt(sh, timeout=timeout)
    return clean_cmd_output(raw, cmd)


def collect_runtime(sh, cfg=False):
    """Collect runtime state from AOS6 switch (read-only)."""
    out = {}
    out["system"] = run_cmd(sh, "show system", timeout=25)
    out["aaa_users"] = run_cmd(sh, "show aaa-device all-users", timeout=35)
    out["dot1x_users"] = run_cmd(sh, "show 802.1x users unp", timeout=35)
    out["mac_table"] = run_cmd(sh, "show mac-address-table", timeout=35)
    if cfg:
        out["aaa_cfg"] = run_cmd(sh, "show configuration snapshot aaa", timeout=60)
        out["vlan_cfg"] = run_cmd(sh, "show configuration snapshot vlan", timeout=45)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", default=os.environ.get("AOS_PASSWORD", ""))
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--mode", choices=["plan", "apply"], default="plan")
    ap.add_argument("--data-vlan", default="")
    ap.add_argument("--legacy-bypass", dest="legacy_bypass", action="store_true")
    ap.add_argument("--ports", default="", help="Optional comma-separated subset, e.g. 1/1,1/2")
    ap.add_argument("--no-save", dest="save", action="store_false")
    ap.add_argument("--report-dir", default="./reports")
    ap.add_argument("--settle-seconds", type=int, default=15)
    ap.add_argument("--ping-missing", dest="ping_missing", action="store_true", default=True)
    ap.add_argument("--no-ping", dest="ping_missing", action="store_false")
    ap.add_argument("--ping-ips", default="", help="Extra comma-separated IPs/hostnames to ping after apply")
    args = ap.parse_args()

    if not args.password:
        print(json.dumps({"ok": False, "error": "AOS_PASSWORD environment variable is empty"}))
        return 1

    result = {
        "ok": False,
        "host": args.host,
        "mode": args.mode,
        "model": "UNKNOWN",
        "version": "UNKNOWN",
        "data_vlan": "",
        "nac_ports_count": 0,
        "already_silent_count": 0,
        "planned_ports_count": 0,
        "planned_ports": [],
        "planned_commands": [],
        "applied_ports_count": 0,
        "save_status": "not-requested",
        "before": {},
        "after": {},
        "diff": {},
        "ping_results": [],
        "report_files": {},
        "error": "",
    }

    c = None
    sh = None
    try:
        c = connect_ssh(args.host, args.user, args.password, args.port)
        sh = c.invoke_shell(width=220, height=80)
        time.sleep(2.5)
        read_until_prompt(sh, timeout=20)
        try:
            run_cmd(sh, "terminal length 0", timeout=10)
        except Exception:
            pass

        # Capture BEFORE runtime + config
        before_rt = collect_runtime(sh, cfg=True)
        parsed = parse_config(
            before_rt["system"],
            before_rt["aaa_cfg"],
            before_rt["vlan_cfg"],
            data_vlan_override=args.data_vlan,
            legacy_bypass=args.legacy_bypass,
        )
        before_auth = parse_aaa_users(before_rt["aaa_users"])
        before_macs = parse_mac_table(before_rt["mac_table"])
        before_dot1x = parse_dot1x_users(before_rt["dot1x_users"])

        report_files = {}
        report_files["before_aaa_users"] = write_report(
            args.report_dir, args.host, "before_aaa_users", before_rt["aaa_users"]
        )
        report_files["before_mac_table"] = write_report(
            args.report_dir, args.host, "before_mac_table", before_rt["mac_table"]
        )
        report_files["before_dot1x_users"] = write_report(
            args.report_dir, args.host, "before_dot1x_users", before_rt["dot1x_users"]
        )

        before_auth_pass = [r for r in before_auth if r.get("result") == "Pass"]
        before_auth_non_pass = [r for r in before_auth if r.get("result") != "Pass"]
        result["before"] = {
            "aaa_total": len(before_auth),
            "auth_pass": len(before_auth_pass),
            "auth_non_pass": before_auth_non_pass,
            "authenticated": before_auth_pass,
            "authenticated_lines": format_auth_lines(before_auth_pass),
            "non_pass_lines": format_auth_lines(before_auth_non_pass),
            "dot1x_count": len(before_dot1x),
            "mac_count": len(before_macs),
            "macs": before_macs,
        }

        target_ports = parsed["target_ports"]
        if args.ports.strip():
            requested = [norm_port(p.strip()) for p in args.ports.split(",") if p.strip()]
            valid = set(parsed["nac_ports"])
            missing = [p for p in requested if p not in valid]
            if missing:
                raise RuntimeError(
                    f"Ports not found among 802.1x/NAC-enabled ports: {', '.join(missing)}"
                )
            target_ports = sorted([p for p in requested if p in target_ports], key=natural_key)

        commands = build_commands(
            target_ports, parsed["data_vlan"], legacy_bypass=parsed["legacy_bypass"]
        )
        result.update(
            {
                "ok": True,
                "model": parsed["model"],
                "version": parsed["version"],
                "data_vlan": parsed["data_vlan"],
                "nac_ports_count": len(parsed["nac_ports"]),
                "already_silent_count": len(parsed["compliant_ports"]),
                "already_silent_ports": parsed["compliant_ports"],
                "planned_ports_count": len(target_ports),
                "planned_ports": target_ports,
                "planned_commands": commands,
                "legacy_bypass": parsed["legacy_bypass"],
                "report_files": report_files,
            }
        )

        if args.mode == "apply" and target_ports:
            progress_path = Path(args.report_dir) / f"{args.host}_aos6_apply_progress.log"
            progress_path.parent.mkdir(parents=True, exist_ok=True)
            total_targets = len(target_ports)

            def log_progress(msg):
                with progress_path.open("a") as fh:
                    fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
                    fh.flush()

            def fmt_dur(seconds):
                seconds = max(0, int(round(seconds)))
                return f"{seconds // 60}m{seconds % 60:02d}s"

            def progress_bar(idx, total):
                pct = (idx / total * 100.0) if total else 100.0
                filled = int(round(pct / 5.0))
                filled = max(0, min(20, filled))
                return f"[{'#' * filled}{'-' * (20 - filled)}] {pct:3.0f}% ({idx}/{total} ports)"

            start_time = time.time()
            log_progress(f"{progress_bar(0, total_targets)} | START apply on {args.host}")
            for idx, p in enumerate(target_ports, 1):
                port_cmds = build_commands(
                    [p], parsed["data_vlan"], legacy_bypass=parsed["legacy_bypass"]
                )
                for cmd in port_cmds:
                    out = run_cmd(sh, cmd, timeout=25)
                    if re.search(r"(?im)(^|\n)\s*(ERROR:|%|\^|Invalid|Unrecognized)", out):
                        result["error"] = f"Command failed on port {p}: `{cmd}` -> {out}"
                        log_progress(f"ERROR on port {p}: {out}")
                        print(json.dumps(result))
                        return 1
                elapsed = time.time() - start_time
                avg_per_port = elapsed / idx if idx else 0
                eta = avg_per_port * (total_targets - idx)
                log_progress(
                    f"{progress_bar(idx, total_targets)} | elapsed {fmt_dur(elapsed)} | "
                    f"ETA {fmt_dur(eta)} | ~{avg_per_port:.1f}s/port | last={p}"
                )
            log_progress(f"{progress_bar(total_targets, total_targets)} | COMMANDS DONE: saving config")
            result["applied_ports_count"] = len(target_ports)

            if args.save:
                save_outputs = []
                for save_cmd in ("write memory", "copy working certified flash-synchro"):
                    out = run_cmd(sh, save_cmd, timeout=90)
                    save_outputs.append(f"{save_cmd}: {out}")
                    if re.search(r"(?im)(^|\n)\s*(ERROR:|Invalid|Unrecognized)", out):
                        result["error"] = f"Save command failed: `{save_cmd}` -> {out}"
                        result["save_status"] = "; ".join(save_outputs)
                        log_progress(
                            f"{progress_bar(total_targets, total_targets)} | SAVE ERROR on `{save_cmd}`: {out}"
                        )
                        print(json.dumps(result))
                        return 1
                result["save_status"] = "; ".join(save_outputs)
                log_progress(
                    f"{progress_bar(total_targets, total_targets)} | SAVE/CERTIFY done "
                    f"(write memory + copy working certified flash-synchro)"
                )

            if args.settle_seconds > 0:
                time.sleep(args.settle_seconds)

            # Capture AFTER runtime + config
            log_progress(f"{progress_bar(total_targets, total_targets)} | capturing AFTER snapshots & pinging missing devices...")
            after_rt = collect_runtime(sh, cfg=True)
            after_auth = parse_aaa_users(after_rt["aaa_users"])
            after_macs = parse_mac_table(after_rt["mac_table"])
            after_dot1x = parse_dot1x_users(after_rt["dot1x_users"])
            after_cfg = parse_config(
                after_rt["system"],
                after_rt["aaa_cfg"],
                after_rt["vlan_cfg"],
                data_vlan_override=parsed["data_vlan"],
                legacy_bypass=parsed["legacy_bypass"],
            )

            report_files["after_aaa_users"] = write_report(
                args.report_dir, args.host, "after_aaa_users", after_rt["aaa_users"]
            )
            report_files["after_mac_table"] = write_report(
                args.report_dir, args.host, "after_mac_table", after_rt["mac_table"]
            )
            report_files["after_dot1x_users"] = write_report(
                args.report_dir, args.host, "after_dot1x_users", after_rt["dot1x_users"]
            )

            auth_missing, auth_new, unauth_after = diff_auth(before_auth, after_auth)
            mac_missing, mac_new = diff_macs(before_macs, after_macs)

            ping_targets = (
                compute_ping_targets(
                    auth_missing,
                    unauth_after,
                    [x.strip() for x in args.ping_ips.split(",") if x.strip()],
                )
                if args.ping_missing
                else []
            )
            ping_results = []
            for t in ping_targets:
                if t["target"]:
                    reachable = ping_target(t["target"])
                else:
                    reachable = None
                ping_results.append({**t, "reachable": reachable})

            after_auth_pass = [r for r in after_auth if r.get("result") == "Pass"]
            after_auth_non_pass = [r for r in after_auth if r.get("result") != "Pass"]
            result["after"] = {
                "direction_in_count": len(
                    [p for p, d in after_cfg["directions"].items() if d == "in"]
                ),
                "all_compliant": len(after_cfg["target_ports"]) == 0,
                "remaining_ports": after_cfg["target_ports"],
                "aaa_total": len(after_auth),
                "auth_pass": len(after_auth_pass),
                "auth_non_pass": after_auth_non_pass,
                "authenticated": after_auth_pass,
                "authenticated_lines": format_auth_lines(after_auth_pass),
                "non_pass_lines": format_auth_lines(after_auth_non_pass),
                "dot1x_count": len(after_dot1x),
                "mac_count": len(after_macs),
                "macs": after_macs,
            }
            ping_result_lines = [
                f"port={t['port'] or '-':<6} mac={t['mac'] or '-':<17} type={t['auth_type'] or '-':<3} "
                f"target={t['target'] or '(no IP/hostname)':<40} kind={t['kind']:<18} reachable={t['reachable']}"
                for t in ping_results
            ]
            result["diff"] = {
                "auth_missing": auth_missing,
                "auth_new": auth_new,
                "unauthenticated_after": unauth_after,
                "mac_missing": mac_missing,
                "mac_new": mac_new,
                "auth_missing_lines": format_auth_lines(auth_missing),
                "auth_new_lines": format_auth_lines(auth_new),
                "unauthenticated_after_lines": format_auth_lines(unauth_after),
                "mac_missing_lines": format_mac_lines(mac_missing),
                "mac_new_lines": format_mac_lines(mac_new),
            }
            result["ping_results"] = ping_results
            result["ping_results_lines"] = ping_result_lines
            result["ok"] = len(after_cfg["target_ports"]) == 0

            report_lines = []
            report_lines.append("=" * 80)
            report_lines.append(f"AOS6 SILENT-PORT BEFORE/AFTER REPORT: {args.host}")
            report_lines.append("=" * 80)
            report_lines.append(
                f"Before Auth: {result['before']['auth_pass']} Pass / "
                f"{len(result['before']['auth_non_pass'])} non-Pass (total {result['before']['aaa_total']}) | "
                f"After Auth: {result['after']['auth_pass']} Pass / "
                f"{len(result['after']['auth_non_pass'])} non-Pass (total {result['after']['aaa_total']})"
            )
            report_lines.append(
                f"Before MAC table: {result['before']['mac_count']} | After MAC table: {result['after']['mac_count']} | "
                f"Missing: {len(mac_missing)} | New: {len(mac_new)}"
            )
            report_lines.append("")
            report_lines.append(f"--- MISSING AUTHENTICATED DEVICES AFTER ({len(auth_missing)}) ---")
            report_lines.extend(format_auth_lines(auth_missing) or ["(none)"])
            report_lines.append("")
            report_lines.append(f"--- UNAUTHENTICATED / BLOCKED AFTER ({len(unauth_after)}) ---")
            report_lines.extend(format_auth_lines(unauth_after) or ["(none)"])
            report_lines.append("")
            report_lines.append(f"--- NEW AUTHENTICATED DEVICES AFTER ({len(auth_new)}) ---")
            report_lines.extend(format_auth_lines(auth_new) or ["(none)"])
            report_lines.append("")
            report_lines.append(f"--- MAC ADDRESSES MISSING AFTER ({len(mac_missing)}) ---")
            report_lines.extend(format_mac_lines(mac_missing) or ["(none)"])
            report_lines.append("")
            report_lines.append(f"--- MAC ADDRESSES NEW AFTER ({len(mac_new)}) ---")
            report_lines.extend(format_mac_lines(mac_new) or ["(none)"])
            report_lines.append("")
            report_lines.append(f"--- PING RESULTS ({len(ping_results)}) ---")
            if not ping_results:
                report_lines.append("(no ping targets)")
            for t in ping_results:
                report_lines.append(
                    f"port={t['port'] or '-':<6} mac={t['mac'] or '-':<17} type={t['auth_type'] or '-':<3} "
                    f"target={t['target'] or '(no IP/hostname)':<40} kind={t['kind']:<18} reachable={t['reachable']}"
                )
            report_lines.append("=" * 80)
            report_files["diff_report"] = write_report(
                args.report_dir, args.host, "silent_diff", "\n".join(report_lines) + "\n"
            )
            result["report_files"] = report_files
            log_progress(
                f"{progress_bar(total_targets, total_targets)} | COMPLETE ok={result['ok']} "
                f"applied={result['applied_ports_count']} missing_auth={len(auth_missing)} "
                f"missing_macs={len(mac_missing)} ping_targets={len(ping_results)}"
            )

        elif args.mode == "plan":
            result["after"] = {
                "note": "plan mode: no changes applied",
                "remaining_ports": target_ports,
            }

        print(json.dumps(result))
        return 0 if result["ok"] else 1
    except Exception as exc:
        result["ok"] = False
        result["error"] = str(exc)
        print(json.dumps(result))
        return 1
    finally:
        try:
            if c is not None:
                c.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
