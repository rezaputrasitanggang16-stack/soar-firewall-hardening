import difflib
import hashlib
import random
import sqlite3
from collections import defaultdict
from datetime import datetime

DB_PATH = "soc_security.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_security_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS threat_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            target_device TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            attempt_count INTEGER NOT NULL,
            threat_score INTEGER NOT NULL,
            action_taken TEXT NOT NULL,
            fortigate_cli TEXT NOT NULL,
            mikrotik_cli TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS config_audits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            baseline_sha256 TEXT NOT NULL,
            running_sha256 TEXT NOT NULL,
            drift_detected INTEGER NOT NULL,
            risk_findings TEXT NOT NULL,
            diff_output TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def generate_simulated_siem_logs():
    attackers = [
        {"ip": "185.220.101.45", "target": "MikroTik-ISP1-Indosat", "type": "Winbox Brute-Force (Port 8291)", "hits": random.randint(18, 45)},
        {"ip": "45.155.205.99", "target": "FortiGate-120G-MainFW", "type": "HTTPS Admin Brute-Force (Port 8443)", "hits": random.randint(12, 30)},
        {"ip": "10.40.12.88", "target": "Hikvision-NVR-01 (VLAN 30)", "type": "Lateral Movement Scan (Guest -> CCTV)", "hits": random.randint(8, 20)},
        {"ip": "103.147.22.14", "target": "MikroTik-ISP2-Remala", "type": "SYN Flood / Port Scan Anomaly", "hits": random.randint(50, 120)},
        {"ip": "192.168.10.55", "target": "Cisco-Meraki-Core", "type": "Normal SNMP Polling", "hits": 1}
    ]
    raw_logs = []
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for item in attackers:
        for _ in range(item["hits"]):
            raw_logs.append({
                "timestamp": now,
                "src_ip": item["ip"],
                "target": item["target"],
                "event": item["type"]
            })
    return raw_logs


def build_mitigation_scripts(ip, attack_type, score):
    safe_name = f"SOAR_BLK_{ip.replace('.', '_')}"
    timeout = "24h" if score >= 85 else "6h"

    fg_cli = (
        f"config firewall address\n"
        f"    edit \"{safe_name}\"\n"
        f"        set subnet {ip} 255.255.255.255\n"
        f"        set comment \"Auto-blocked by SOAR: {attack_type} (Score: {score})\"\n"
        f"    next\n"
        f"end\n"
        f"config firewall addrgrp\n"
        f"    edit \"SOAR_AUTO_BLACKLIST\"\n"
        f"        append member \"{safe_name}\"\n"
        f"    next\n"
        f"end"
    )

    mt_cli = (
        f"/ip firewall address-list add list=SOAR_BLACKLIST address={ip} "
        f"timeout={timeout} comment=\"SOAR Auto-Block: {attack_type} | Score={score}\""
    )
    return fg_cli, mt_cli


def run_soar_threat_pipeline():
    raw_logs = generate_simulated_siem_logs()
    grouped = defaultdict(lambda: {"count": 0, "target": "", "event": ""})

    for entry in raw_logs:
        key = entry["src_ip"]
        grouped[key]["count"] += 1
        grouped[key]["target"] = entry["target"]
        grouped[key]["event"] = entry["event"]

    conn = get_db()
    cur = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    blocked_summary = []

    for src_ip, info in grouped.items():
        hits = info["count"]
        if hits < 5:
            continue

        base_score = min(100, 40 + (hits * 2))
        if "Lateral Movement" in info["event"] or "FortiGate" in info["target"]:
            base_score = min(100, base_score + 15)

        fg_cli, mt_cli = build_mitigation_scripts(src_ip, info["event"], base_score)
        action = "AUTO-BLOCKED (FortiGate + MikroTik)"

        cur.execute("""
            INSERT INTO threat_events
            (timestamp, source_ip, target_device, attack_type, attempt_count, threat_score, action_taken, fortigate_cli, mikrotik_cli)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (timestamp, src_ip, info["target"], info["event"], hits, base_score, action, fg_cli, mt_cli))

        blocked_summary.append({
            "timestamp": timestamp,
            "source_ip": src_ip,
            "target_device": info["target"],
            "attack_type": info["event"],
            "attempt_count": hits,
            "threat_score": base_score,
            "action_taken": action,
            "fortigate_cli": fg_cli,
            "mikrotik_cli": mt_cli
        })

    conn.commit()
    conn.close()
    return blocked_summary


def run_configuration_drift_audit(
    baseline_path="configs/fortigate_baseline.conf",
    running_path="configs/fortigate_running.conf"
):
    with open(baseline_path, "r", encoding="utf-8-sig") as f:
        base_lines = f.readlines()
    with open(running_path, "r", encoding="utf-8-sig") as f:
        run_lines = f.readlines()

    base_sha = hashlib.sha256("".join(base_lines).encode()).hexdigest()
    run_sha = hashlib.sha256("".join(run_lines).encode()).hexdigest()
    drift_detected = 1 if base_sha != run_sha else 0

    diff_lines = list(difflib.unified_diff(
        base_lines, run_lines,
        fromfile="fortigate_baseline.conf (Golden)",
        tofile="fortigate_running.conf (Current)",
        lineterm=""
    ))
    diff_text = "\n".join(diff_lines) if diff_lines else "No configuration drift detected."

    findings = []
    running_str = "".join(run_lines)
    if "telnet" in running_str or "http " in running_str:
        findings.append("HIGH RISK: Insecure management protocol (HTTP/Telnet) enabled on WAN1_INDOSAT.")
    if 'set name "BLOCK_GUEST_TO_PHYSICAL_SEC"' in running_str and "set action accept" in running_str.split('BLOCK_GUEST_TO_PHYSICAL_SEC')[1]:
        findings.append("CRITICAL DRIFT: Firewall policy 'BLOCK_GUEST_TO_PHYSICAL_SEC' changed from DENY to ACCEPT (Guest can reach CCTV/AccessDoor VLAN!).")

    if not findings and drift_detected:
        findings.append("MEDIUM DRIFT: Configuration hash mismatch detected.")
    elif not findings:
        findings.append("COMPLIANT: Running configuration matches Golden Baseline SHA-256.")

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO config_audits
        (timestamp, baseline_sha256, running_sha256, drift_detected, risk_findings, diff_output)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (timestamp, base_sha, run_sha, drift_detected, " | ".join(findings), diff_text))
    conn.commit()
    conn.close()

    return {
        "timestamp": timestamp,
        "baseline_sha256": base_sha,
        "running_sha256": run_sha,
        "drift_detected": bool(drift_detected),
        "findings": findings,
        "diff_output": diff_text
    }
