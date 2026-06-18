# mini-soc

A multi-agent LangGraph pipeline for real-time attack detection and response, built on a Ubuntu VM with Wazuh, Suricata, and Apache2.

---

## Overview

mini-soc is a Security Operations Center project built at Princess Sumaya University for Technology (PSUT). It uses a multi-agent architecture to collect, analyze, hunt, and respond to security events in real time across a simulated attack environment.

---

## Architecture

```
CollectorAgent → AnalystAgent → HunterAgent → OrchestratorAgent
```

- **CollectorAgent** — reads logs from Wazuh, Suricata, Apache2 access logs, and auth.log
- **AnalystAgent** — assigns severity levels and maps events to MITRE ATT&CK tactics
- **HunterAgent** — correlates events across sources, detects kill chains and IOC patterns
- **OrchestratorAgent** — uses GPT to make block/escalate/monitor decisions and auto-responds

---

## Tech Stack

| Layer | Technology |
|---|---|
| Agent Framework | LangGraph |
| LLM | GPT (OpenAI) |
| IDS/HIDS | Wazuh + Suricata |
| Web Server | Apache2 |
| Network | ZeroTier VPN |
| Dashboard | HTML/JS (served via Apache2) |
| OS | Ubuntu Server (VM) |

---

## Attack Types Detected

- SSH brute force (via auth.log)
- Web attacks — SQL injection, directory traversal, scanner tools (via Apache access.log)
- Network intrusions (via Suricata)
- Port scanning and reconnaissance
- Privilege escalation attempts

---

## Project Structure

```
mini-soc/
├── mini_soc_final.py     # Multi-agent pipeline
├── soc_dashboard.html    # Live SOC dashboard
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## Team

Built by Jalal Toubeh, Lily Khaled
Supervised by Dr. Ammar Odeh — Princess Sumaya University for Technology (PSUT), 2026
