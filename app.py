from flask import Flask, jsonify, render_template, Response
from threat_engine import (
    get_db,
    init_security_db,
    run_configuration_drift_audit,
    run_soar_threat_pipeline,
)

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("soc_dashboard.html")


@app.route("/api/simulate-attack", methods=["POST"])
def api_simulate_attack():
    blocked = run_soar_threat_pipeline()
    return jsonify({"status": "mitigated", "blocked_count": len(blocked), "events": blocked})


@app.route("/api/audit-config", methods=["POST"])
def api_audit_config():
    audit = run_configuration_drift_audit()
    return jsonify(audit)


@app.route("/api/soc-state", methods=["GET"])
def api_soc_state():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) as total FROM threat_events")
    if cur.fetchone()["total"] == 0:
        conn.close()
        run_soar_threat_pipeline()
        run_configuration_drift_audit()
        conn = get_db()
        cur = conn.cursor()

    cur.execute("SELECT * FROM threat_events ORDER BY id DESC LIMIT 12")
    threats = [dict(r) for r in cur.fetchall()]

    cur.execute("SELECT * FROM config_audits ORDER BY id DESC LIMIT 1")
    latest_audit = dict(cur.fetchone())

    conn.close()
    return jsonify({"threats": threats, "audit": latest_audit})


@app.route("/api/download-mitigation-cli", methods=["GET"])
def download_mitigation_cli():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT source_ip, attack_type, fortigate_cli, mikrotik_cli FROM threat_events ORDER BY id DESC LIMIT 10")
    rows = cur.fetchall()
    conn.close()

    lines = [
        "# ========================================================",
        "# AUTOMATED SOAR MITIGATION SCRIPT (FORTIGATE & MIKROTIK)",
        "# ========================================================\n",
        "### [1] FORTIGATE 120G (FortiOS CLI) ###\n"
    ]
    for r in rows:
        lines.append(r["fortigate_cli"] + "\n")

    lines.append("\n### [2] MIKROTIK DUAL-ISP ROUTEROS CLI ###\n")
    for r in rows:
        lines.append(r["mikrotik_cli"])

    return Response(
        "\n".join(lines),
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment;filename=soar_firewall_blocklist.txt"}
    )


init_security_db()

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5001)
