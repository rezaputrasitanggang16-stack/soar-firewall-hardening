# 🛡️ SOAR Automated Firewall Hardening & Configuration Drift Auditor

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-REST_API-black?style=for-the-badge&logo=flask)
![Security](https://img.shields.io/badge/SOAR-FortiGate_&_MikroTik-red?style=for-the-badge)
![Audit](https://img.shields.io/badge/SHA--256-Config_Drift_Audit-emerald?style=for-the-badge)

Sistem **Security Orchestration, Automation, and Response (SOAR)** berbasis Python yang dirancang untuk mengotomatisasi pertahanan siber pada infrastruktur jaringan enterprise (**FortiGate 120G**, **MikroTik Dual-ISP Indosat & Remala**, **Cisco Meraki**, serta segmen keamanan fisik **Hikvision NVR & AccessDoor**).

## 🖥️ SOC Security War-Room Preview

![SOC War-Room Dashboard](soc-warroom.png)

---

## 🏗️ Arsitektur Pertahanan Siber & Automasi

```mermaid
graph LR
    A[SIEM Logs: FortiGate, MikroTik, Meraki] --> B[Threat Correlation Engine]
    B --> C{Threat Score High?}
    C -->|Yes| D[Auto-Generate CLI Blocklist]
    E[Baseline vs Running Config] --> F[SHA-256 Drift Auditor]
    D --> G[SOC War-Room Dashboard]
    F --> G
```

## 🚀 Fitur Utama & Kapabilitas Teknis

1. **SIEM Log Correlation & Threat Scoring (`threat_engine.py`)**
   * Mengelompokkan anomali serangan secara real-time berdasarkan alamat IP sumber dan menghitung **Threat Score (0–100)**.
   * Mendeteksi *Winbox Brute-Force (Port 8291)* pada MikroTik, *HTTPS Admin Brute-Force (Port 8443)* pada FortiGate 120G, *SYN Flood* pada jalur WAN, serta *Lateral Movement* dari jaringan Guest WiFi menuju **VLAN 30 (CCTV Hikvision & AccessDoor)**.
2. **Automated SOAR Mitigation Script Generator**
   * Secara otomatis menyusun perintah blokir CLI siap-eksekusi untuk **FortiGate 120G (`config firewall address` & `SOAR_AUTO_BLACKLIST`)** dan **MikroTik RouterOS (`/ip firewall address-list`)** dengan durasi blokir dinamis (6 jam hingga 24 jam).
3. **SHA-256 Configuration Drift & Policy Auditor**
   * Membandingkan hash kriptografi **SHA-256** dan baris konfigurasi (`difflib`) antara *Golden Baseline* (`fortigate_baseline.conf`) dan *Running Config* (`fortigate_running.conf`) untuk mendeteksi pembukaan port tidak aman (`HTTP`/`Telnet` di WAN) maupun perubahan aturan *firewall policy* lintas VLAN.
4. **Interactive SOC War-Room & One-Click CLI Export**
   * Dashboard web gelap untuk mensimulasikan serangan siber, menginspeksi *Unified Diff* konfigurasi, dan mengunduh skrip mitigasi firewall dalam format `.txt`.

---

## 📂 Struktur Repositori

```text
soar-firewall-hardening/
├── .github/workflows/security-audit.yml  # CI/CD automated security verification
├── configs/
│   ├── fortigate_baseline.conf           # Standar konfigurasi aman FortiGate 120G
│   └── fortigate_running.conf            # Snapshot konfigurasi untuk audit drift
├── templates/
│   └── soc_dashboard.html                # Antarmuka Web SOC War-Room
├── app.py                                # Backend Flask REST API & SQLite storage
├── threat_engine.py                      # Mesin korelasi ancaman & audit SHA-256
├── requirements.txt                      # Dependensi Python
└── soc-warroom.png                       # Tangkapan layar dashboard
```

---

## ⚙️ Cara Menjalankan di Lokal

1. **Install dependensi:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Jalankan server SOC War-Room:**
   ```bash
   python app.py
   ```
3. **Akses Dashboard:**
   Buka browser dan kunjungi **`http://127.0.0.1:5001`**, lalu klik tombol **Simulate Cyber Attack** atau **Export CLI Blocklist (.txt)**.
