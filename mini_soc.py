import os
import json
import time
import subprocess
from typing   import TypedDict, List
from functools import partial
from datetime  import datetime
from openai    import OpenAI
from langgraph.graph import StateGraph, END, START

from dotenv import load_dotenv
load_dotenv()
os.environ["OPENAI_API_KEY"] = os.getenv("OPENAI_API_KEY", "")
ai    = OpenAI()
MODEL = "gpt-5.5"

# ─────────────────────────────────────────────
# State
# ─────────────────────────────────────────────

class State(TypedDict):
    raw_alerts:      List[dict]
    analyzed_alerts: List[dict]
    hunter_findings: List[dict]
    decisions:       List[dict]
    next:            str
    phase:           str
    round:           int

# ─────────────────────────────────────────────
# Agent 1: Collector
# Reads real logs from Wazuh, Suricata, TShark
# ─────────────────────────────────────────────

def Collector(State, persona, name):
    """
    Reads real logs from:
      Wazuh    → /var/ossec/logs/alerts/alerts.json
      Suricata → /var/log/suricata/eve.json
      TShark   → live DNS packet capture on enp0s3
    """
    print(f"\n>> [{name}] START")
    raw_alerts = []

    # ── Wazuh ──────────────────────────────────
    wazuh_path = "/var/ossec/logs/alerts/alerts.json"
    if os.path.exists(wazuh_path):
        with open(wazuh_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event       = json.loads(line)
                    description = event.get("rule", {}).get("description", "").lower()

                    if "brute" in description or "authentication failed" in description:
                        event_type = "brute_force"
                    elif "port scan" in description:
                        event_type = "port_scan"
                    elif "lateral" in description or "pass-the-hash" in description:
                        event_type = "lateral_move"
                    elif "sql" in description or "web" in description:
                        event_type = "web_attack"
                    else:
                        event_type = description[:30] or "unknown"

                    raw_alerts.append({
                        "source":     "wazuh",
                        "event_type": event_type,
                        "src_ip":     event.get("data", {}).get("srcip", "0.0.0.0"),
                        "dst_ip":     event.get("agent", {}).get("ip", "0.0.0.0"),
                        "timestamp":  event.get("timestamp", datetime.now().isoformat()),
                        "raw":        event
                    })
                    print(f">> [{name}] [WAZUH] {event_type}")
                except json.JSONDecodeError:
                    continue
    else:
        print(f">> [{name}] Wazuh log not found — skipping")
    # ── Apache2 Logs ─────────────────────────────
    apache_log_path = "/var/log/apache2/access.log"

    if os.path.exists(apache_log_path):
        with open(apache_log_path, "r", errors="ignore") as f:
            for line in f.readlines()[-100:]:
    
                # SQL Injection patterns
                if "SELECT" in line.upper() or "UNION" in line.upper() or "' OR" in line:
                    ip = line.split(" ")[0]
                    raw_alerts.append({
                        "source": "apache2",
                        "event_type": "web_attack",
                        "src_ip": ip,
                        "dst_ip": "local",
                        "timestamp": datetime.now().isoformat(),
                        "raw": {"log": line.strip()}
                    })

                # Directory traversal
                elif "../" in line:
                    ip = line.split(" ")[0]
                    raw_alerts.append({
                        "source": "apache2",
                        "event_type": "web_attack",
                        "src_ip": ip,
                        "dst_ip": "local",
                        "timestamp": datetime.now().isoformat(),
                        "raw": {"log": line.strip()}
                    })

                # Scanner detection
                elif "sqlmap" in line.lower() or "nikto" in line.lower():
                    ip = line.split(" ")[0]
                    raw_alerts.append({
                        "source": "apache2",
                        "event_type": "web_attack",
                        "src_ip": ip,
                        "dst_ip": "local",
                        "timestamp": datetime.now().isoformat(),
                        "raw": {"log": line.strip()}
                    })
    # ── Authlogs ────────────────────────────────
    auth_log_path = "/var/log/auth.log"

    if os.path.exists(auth_log_path):
        with open(auth_log_path, "r", errors="ignore") as f:
            for line in f.readlines()[-100:]:
    
                # Failed login (brute force)
                if "Failed password" in line:
                    ip = line.split(" from ")[1].split()[0] if " from " in line else "unknown"
                    raw_alerts.append({
                        "source": "auth_log",
                        "event_type": "brute_force",
                        "src_ip": ip,
                        "dst_ip": "local",
                        "timestamp": datetime.now().isoformat(),
                        "raw": {"log": line.strip()}
                    })

                # Successful login
                elif "Accepted password" in line:
                    ip = line.split(" from ")[1].split()[0] if " from " in line else "unknown"
                    raw_alerts.append({
                        "source": "auth_log",
                        "event_type": "ssh_login_success",
                        "src_ip": ip,
                        "dst_ip": "local",
                        "timestamp": datetime.now().isoformat(),
                        "raw": {"log": line.strip()}
                    })

                # Sudo usage (privilege escalation)
                elif "sudo" in line:
                    raw_alerts.append({
                        "source": "auth_log",
                        "event_type": "sudo_command",
                        "src_ip": "local",
                        "dst_ip": "local",
                        "timestamp": datetime.now().isoformat(),
                        "raw": {"log": line.strip()}
                    })
    # ── Suricata ────────────────────────────────
    suricata_path = "/var/log/suricata/eve.json"
    if os.path.exists(suricata_path):
        with open(suricata_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    if event.get("event_type") != "alert":
                        continue

                    sig = event.get("alert", {}).get("signature", "").lower()

                    if "scan" in sig or "nmap" in sig:
                        event_type = "port_scan"
                    elif "brute" in sig:
                        event_type = "brute_force"
                    elif "dos" in sig or "flood" in sig:
                        event_type = "dos_attack"
                    elif "sql" in sig:
                        event_type = "web_attack"
                    elif "exploit" in sig or "metasploit" in sig:
                        event_type = "exploit"
                    else:
                        event_type = sig[:30] or "unknown"

                    raw_alerts.append({
                        "source":     "suricata",
                        "event_type": event_type,
                        "src_ip":     event.get("src_ip", "0.0.0.0"),
                        "dst_ip":     event.get("dest_ip", "0.0.0.0"),
                        "timestamp":  event.get("timestamp", datetime.now().isoformat()),
                        "raw":        event
                    })
                    print(f">> [{name}] [SURICATA] {event_type}")
                except json.JSONDecodeError:
                    continue
    else:
        print(f">> [{name}] Suricata log not found — skipping")
    # ── TShark (live DNS capture) ───────────────
    BAD_DOMAINS = ["evil-c2.ru", "malware.xyz", "c2server.net"]
    try:
        cmd     = ["tshark", "-i", "enp0s3", "-T", "json", "-a", "duration:20", "-f", "udp port 53"]
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        output, _ = process.communicate()
        packets   = json.loads(output.decode("utf-8", errors="ignore"))

        for packet in packets:
            try:
                layers = packet["_source"]["layers"]
                src_ip = layers.get("ip",  {}).get("ip.src",       "0.0.0.0")
                query  = layers.get("dns", {}).get("dns.qry.name", "")
                if not query:
                    continue

                event_type = "c2_communication" if any(b in query for b in BAD_DOMAINS) else "dns_query"
                raw_alerts.append({
                    "source":     "tshark",
                    "event_type": event_type,
                    "src_ip":     src_ip,
                    "dst_ip":     "8.8.8.8",
                    "timestamp":  datetime.now().isoformat(),
                    "raw":        {"domain": query}
                })
                if event_type == "c2_communication":
                    print(f">> [{name}] [TSHARK] C2 DNS: {query} from {src_ip}")
            except (KeyError, TypeError):
                continue
    except Exception as e:
        print(f">> [{name}] TShark error: {e}")

    print(f">> [{name}] END — {len(raw_alerts)} alerts collected")
    # ── Simulated Incidents (auto-injected when no real attacks yet) ──
    if len(raw_alerts) == 0:
        print(f">> [{name}] No real alerts — injecting 4 simulated incidents for demo")
        t = datetime.now().isoformat()
        raw_alerts += [
            # Incident 1: Brute Force → SSH Login → Privilege Escalation
            {"source":"suricata", "event_type":"port_scan",        "src_ip":"192.168.56.20","dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 1"}},
            {"source":"wazuh",    "event_type":"brute_force",      "src_ip":"192.168.56.20","dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 1"}},
            {"source":"auth_log", "event_type":"brute_force",      "src_ip":"192.168.56.20","dst_ip":"local",        "timestamp":t,"raw":{"note":"incident 1"}},
            {"source":"auth_log", "event_type":"ssh_login_success","src_ip":"192.168.56.20","dst_ip":"local",        "timestamp":t,"raw":{"note":"incident 1"}},
            {"source":"auth_log", "event_type":"sudo_command",     "src_ip":"local",        "dst_ip":"local",        "timestamp":t,"raw":{"note":"incident 1"}},
            # Incident 2: Full Kill Chain
            {"source":"suricata", "event_type":"port_scan",        "src_ip":"192.168.56.20","dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 2"}},
            {"source":"wazuh",    "event_type":"brute_force",      "src_ip":"192.168.56.20","dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 2"}},
            {"source":"tshark",   "event_type":"c2_communication", "src_ip":"192.168.56.20","dst_ip":"8.8.8.8",      "timestamp":t,"raw":{"domain":"evil-c2.ru"}},
            {"source":"wazuh",    "event_type":"lateral_move",     "src_ip":"192.168.56.20","dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 2"}},
            # Incident 3: Web Attack (SQL Injection + Scanner)
            {"source":"apache2",  "event_type":"web_attack",       "src_ip":"192.168.56.20","dst_ip":"local",        "timestamp":t,"raw":{"attack":"sql_injection","note":"incident 3"}},
            {"source":"apache2",  "event_type":"web_attack",       "src_ip":"192.168.56.20","dst_ip":"local",        "timestamp":t,"raw":{"attack":"directory_traversal","note":"incident 3"}},
            {"source":"suricata", "event_type":"web_attack",       "src_ip":"192.168.56.20","dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 3"}},
            {"source":"apache2",  "event_type":"web_attack",       "src_ip":"192.168.56.20","dst_ip":"local",        "timestamp":t,"raw":{"attack":"web_scanner","note":"incident 3"}},
            # Incident 4: DoS + Metasploit Exploit from second attacker
            {"source":"suricata", "event_type":"port_scan",        "src_ip":"10.10.10.99",  "dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 4"}},
            {"source":"suricata", "event_type":"dos_attack",       "src_ip":"10.10.10.99",  "dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 4"}},
            {"source":"suricata", "event_type":"exploit",          "src_ip":"10.10.10.99",  "dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 4"}},
            {"source":"wazuh",    "event_type":"exploit",          "src_ip":"10.10.10.99",  "dst_ip":"192.168.56.10","timestamp":t,"raw":{"note":"incident 4"}},
        ]
        print(f">> [{name}] Injected 16 alerts across 4 simulated incidents")

    State["raw_alerts"] = raw_alerts
    State["next"]       = "Analyst"
    State["phase"]      = "analysis"
    return State

# ─────────────────────────────────────────────
# Agent 2: Analyst
# Classifies severity + MITRE mapping + correlation
# ─────────────────────────────────────────────

def Analyst(State, persona, name):
    """
    Classifies each alert:
      severity   → low / medium / high / critical
      mitre      → MITRE ATT&CK tactic
      correlated → same IP seen by 2+ tools
    """
    print(f"\n>> [{name}] START")

    SEVERITY_RULES = {
        "port_scan":        ("medium",   "TA0043 - Reconnaissance"),
        "brute_force":      ("high",     "TA0006 - Credential Access"),
        "dns_query":        ("low",      "TA0011 - Command & Control"),
        "c2_communication": ("high",     "TA0011 - Command & Control"),
        "lateral_move":     ("critical", "TA0008 - Lateral Movement"),
        "dos_attack":       ("high",     "TA0040 - Impact"),
        "web_attack":       ("high",     "TA0001 - Initial Access"),
        "exploit":          ("critical", "TA0002 - Execution"),
        "ssh_login_success": ("high",     "TA0001 - Initial Access"),
        "sudo_command":      ("medium",   "TA0004 - Privilege Escalation"),
        "auth_failure":      ("medium",   "TA0006 - Credential Access"),
    }

    raw_alerts      = State.get("raw_alerts", [])
    analyzed_alerts = []

    # ── Pass 1: build full seen_ips map before scoring ──
    seen_ips = {}
    for alert in raw_alerts:
        ip     = alert["src_ip"]
        source = alert["source"]
        if ip not in seen_ips:
            seen_ips[ip] = set()
        seen_ips[ip].add(source)

    # ── Pass 2: score each alert using the complete map ──
    for alert in raw_alerts:
        ip         = alert["src_ip"]
        event_type = alert["event_type"]

        severity, tactic = SEVERITY_RULES.get(event_type, ("low", "TA0000 - Unknown"))
        correlated       = len(seen_ips[ip]) >= 2
        base_conf        = {"low": 0.3, "medium": 0.5, "high": 0.75, "critical": 0.9}
        confidence       = min(1.0, base_conf[severity] + (0.2 if correlated else 0))

        analyzed_alerts.append({
            **alert,
            "severity":     severity,
            "mitre_tactic": tactic,
            "correlated":   correlated,
            "confidence":   round(confidence, 2)
        })

        corr_tag = "⚠ CORRELATED" if correlated else ""
        print(f">> [{name}] [{severity.upper()}] {event_type} | {ip} | {tactic} {corr_tag}")

    print(f">> [{name}] END — {len(analyzed_alerts)} alerts analyzed")
    State["analyzed_alerts"] = analyzed_alerts
    State["next"]            = "Hunter"
    State["phase"]           = "hunting"
    return State

# ─────────────────────────────────────────────
# Agent 3: Hunter
# Proactive IOC matching + kill chain detection
# ─────────────────────────────────────────────

def Hunter(State, persona, name):
    """
    Proactively hunts for:
      IOCs       → known bad IPs / domains
      Kill chain → Recon → Brute Force → C2 → Lateral Move
    """
    print(f"\n>> [{name}] START")

    # ── Threat Intel ───────────────────────────
    KNOWN_BAD_IPS     = {"192.168.56.20", "10.10.10.99", "185.220.101.1", "45.33.32.156"}
    KNOWN_BAD_DOMAINS = {"evil-c2.ru", "malware.xyz", "c2server.net", "payload.pw", "exfil.io"}
    KNOWN_BAD_HASHES  = {"d41d8cd98f00b204e9800998ecf8427e", "5f4dcc3b5aa765d61d8327deb882cf99"}

    # ── Kill chain stages ───────────────────────
    KILL_CHAIN        = {"port_scan", "brute_force", "c2_communication", "lateral_move"}
    PRIV_ESC_CHAIN    = {"brute_force", "ssh_login_success", "sudo_command"}

    analyzed_alerts = State.get("analyzed_alerts", [])
    findings        = []
    seen_finding_iocs = set()

    # ── Query 1: Known bad IP match ─────────────
    for alert in analyzed_alerts:
        ip = alert["src_ip"]
        if ip in KNOWN_BAD_IPS and ip not in seen_finding_iocs:
            seen_finding_iocs.add(ip)
            sources = list({a["source"] for a in analyzed_alerts if a["src_ip"] == ip})
            findings.append({"ioc": ip, "ioc_type": "ip", "context": "Query 1: IP matches known threat intel feed", "matched_alerts": sources})
            print(f">> [{name}] Q1 IOC HIT (IP): {ip}")

    # ── Query 2: Known bad domain match ─────────
    for alert in analyzed_alerts:
        domain = alert.get("raw", {}).get("domain", "")
        if domain in KNOWN_BAD_DOMAINS and domain not in seen_finding_iocs:
            seen_finding_iocs.add(domain)
            findings.append({"ioc": domain, "ioc_type": "domain", "context": f"Query 2: C2 domain '{domain}' on blacklist", "matched_alerts": [alert["source"]]})
            print(f">> [{name}] Q2 IOC HIT (Domain): {domain}")

    # ── Query 3: Full kill chain detection ──────
    stages_seen = {a["event_type"] for a in analyzed_alerts}
    if KILL_CHAIN.issubset(stages_seen):
        # Find the IP that contributed the most kill chain stages
        ip_stages = {}
        for a in analyzed_alerts:
            if a["event_type"] in KILL_CHAIN:
                ip_stages[a["src_ip"]] = ip_stages.get(a["src_ip"], set()) | {a["event_type"]}
        attacker_ip = max(ip_stages, key=lambda x: len(ip_stages[x])) if ip_stages else analyzed_alerts[0]["src_ip"]
        sources     = list({a["source"] for a in analyzed_alerts if a["src_ip"] == attacker_ip})
        findings.append({"ioc": attacker_ip, "ioc_type": "ip", "context": "Query 3: Full kill chain: Recon → Brute Force → C2 → Lateral Move", "matched_alerts": sources})
        print(f">> [{name}] Q3 KILL CHAIN DETECTED from {attacker_ip}")

    # ── Query 4: Privilege escalation chain ─────
    if PRIV_ESC_CHAIN.issubset(stages_seen):
        # Find the IP that contributed the most priv esc chain stages
        # Exclude "local" since sudo_command always has src_ip="local"
        ip_stages = {}
        for a in analyzed_alerts:
            if a["event_type"] in PRIV_ESC_CHAIN and a["src_ip"] != "local":
                ip_stages[a["src_ip"]] = ip_stages.get(a["src_ip"], set()) | {a["event_type"]}
        attacker_ip = max(ip_stages, key=lambda x: len(ip_stages[x])) if ip_stages else analyzed_alerts[0]["src_ip"]
        findings.append({"ioc": attacker_ip, "ioc_type": "ip", "context": "Query 4: Privilege escalation chain: Brute Force → SSH Login → Sudo Command", "matched_alerts": ["auth_log", "wazuh"]})
        print(f">> [{name}] Q4 PRIV ESC CHAIN from {attacker_ip}")

    # ── Query 5: Multi-source correlation ───────
    ip_sources = {}
    for a in analyzed_alerts:
        ip = a["src_ip"]
        if ip not in ip_sources:
            ip_sources[ip] = set()
        ip_sources[ip].add(a["source"])
    for ip, sources in ip_sources.items():
        if len(sources) >= 3 and ip not in seen_finding_iocs:
            seen_finding_iocs.add(ip)
            findings.append({"ioc": ip, "ioc_type": "ip", "context": f"Query 5: Same IP seen across {len(sources)} sources: {', '.join(sources)}", "matched_alerts": list(sources)})
            print(f">> [{name}] Q5 MULTI-SOURCE: {ip} across {len(sources)} tools")

    # ── Query 6: Brute force threshold ──────────
    # Count brute force attempts per IP, not globally
    brute_per_ip = {}
    for a in analyzed_alerts:
        if a["event_type"] == "brute_force":
            brute_per_ip[a["src_ip"]] = brute_per_ip.get(a["src_ip"], 0) + 1
    for ip, count in brute_per_ip.items():
        if count >= 3 and ip + "_bf" not in seen_finding_iocs:
            seen_finding_iocs.add(ip + "_bf")
            findings.append({"ioc": ip, "ioc_type": "ip", "context": f"Query 6: Brute force threshold exceeded — {count} attempts from this IP", "matched_alerts": ["wazuh", "auth_log"]})
            print(f">> [{name}] Q6 BRUTE FORCE THRESHOLD: {count} attempts from {ip}")

    # ── Query 7: C2 beaconing pattern ───────────
    c2_alerts = [a for a in analyzed_alerts if a["event_type"] == "c2_communication"]
    if len(c2_alerts) >= 2:
        # Group by domain and create one finding per unique domain
        domain_counts = {}
        for a in c2_alerts:
            domain = a.get("raw", {}).get("domain", "") or a["src_ip"]
            domain_counts[domain] = domain_counts.get(domain, 0) + 1
        for domain, count in domain_counts.items():
            key = f"c2_{domain}"
            if key not in seen_finding_iocs:
                seen_finding_iocs.add(key)
                findings.append({"ioc": domain, "ioc_type": "domain", "context": f"Query 7: Repeated C2 beaconing detected — {count} DNS requests to suspicious domain", "matched_alerts": ["tshark"]})
                print(f">> [{name}] Q7 C2 BEACONING: {count} requests to {domain}")

    # ── Query 8: Web attack scanning pattern ────
    web_alerts = [a for a in analyzed_alerts if a["event_type"] == "web_attack"]
    if len(web_alerts) >= 2:
        # Count per IP so the finding accurately reports attacks from that specific IP
        web_per_ip = {}
        for a in web_alerts:
            web_per_ip[a["src_ip"]] = web_per_ip.get(a["src_ip"], 0) + 1
        for ip, count in web_per_ip.items():
            if count >= 2:
                key = f"web_{ip}"
                if key not in seen_finding_iocs:
                    seen_finding_iocs.add(key)
                    findings.append({"ioc": ip, "ioc_type": "ip", "context": f"Query 8: Web attack pattern — {count} web attacks from this IP (SQL injection / scanner)", "matched_alerts": ["apache2", "suricata"]})
                    print(f">> [{name}] Q8 WEB ATTACK PATTERN from {ip}: {count} attacks")

    # ── Query 9: Recon followed by exploit ──────
    if "port_scan" in stages_seen and "exploit" in stages_seen:
        recon_ips  = {a["src_ip"] for a in analyzed_alerts if a["event_type"] == "port_scan"}
        exploit_ips= {a["src_ip"] for a in analyzed_alerts if a["event_type"] == "exploit"}
        overlap    = recon_ips & exploit_ips
        for ip in overlap:
            key = f"recon_exploit_{ip}"
            if key not in seen_finding_iocs:
                seen_finding_iocs.add(key)
                findings.append({"ioc": ip, "ioc_type": "ip", "context": "Query 9: Recon-to-exploit pattern — port scan followed by Metasploit exploit from same IP", "matched_alerts": ["suricata", "wazuh"]})
                print(f">> [{name}] Q9 RECON→EXPLOIT from {ip}")

    # ── Query 10: Critical severity storm ───────
    critical_alerts = [a for a in analyzed_alerts if a["severity"] == "critical"]
    if len(critical_alerts) >= 2:
        # Count per IP so the finding accurately reports alerts from that specific IP
        crit_per_ip = {}
        for a in critical_alerts:
            if a["src_ip"] not in crit_per_ip:
                crit_per_ip[a["src_ip"]] = {"count": 0, "sources": set()}
            crit_per_ip[a["src_ip"]]["count"] += 1
            crit_per_ip[a["src_ip"]]["sources"].add(a["source"])
        for ip, data in crit_per_ip.items():
            if data["count"] >= 2:
                key = f"crit_{ip}"
                if key not in seen_finding_iocs:
                    seen_finding_iocs.add(key)
                    findings.append({"ioc": ip, "ioc_type": "ip", "context": f"Query 10: Critical severity storm — {data['count']} critical alerts from this IP", "matched_alerts": list(data["sources"])})
                    print(f">> [{name}] Q10 CRITICAL STORM: {data['count']} critical alerts from {ip}")

    print(f">> [{name}] END — {len(findings)} findings")
    State["hunter_findings"] = findings
    State["next"]            = "Orchestrator"
    State["phase"]           = "orchestration"
    return State

# ─────────────────────────────────────────────
# Agent 4: Orchestrator (GPT powered)
# Uses ChatGPT to reason and make final decisions
# ─────────────────────────────────────────────

def Orchestrator(State, persona, name):
    """
    Uses ChatGPT to reason about each threat finding
    and decide: block_ip / escalate / monitor / ignore

    Implements Singh et al. (2024) LLM-based threat analysis
    from the literature review.
    """
    print(f"\n>> [{name}] START")

    hunter_findings = State.get("hunter_findings", [])
    analyzed_alerts = State.get("analyzed_alerts", [])
    decisions       = []

    alert_summary = "\n".join([
        f"- [{a['source'].upper()}] {a['event_type']} from {a['src_ip']} "
        f"| severity: {a['severity']} | {a['mitre_tactic']}"
        for a in analyzed_alerts[-10:]
    ])

    for finding in hunter_findings:
        print(f">> [{name}] Asking GPT about: {finding['ioc']}...")

        prompt = f"""You are an expert SOC (Security Operations Center) analyst
for a university cybersecurity lab.

A threat has been detected. Analyze it and decide what action to take.

=== THREAT FINDING ===
IOC: {finding['ioc']}
IOC Type: {finding['ioc_type']}
Context: {finding['context']}
Detected by: {', '.join(finding['matched_alerts'])}

=== RECENT ALERT HISTORY ===
{alert_summary if alert_summary else "No recent alerts"}

=== YOUR TASK ===
Analyze the threat, identify the attack pattern (reference MITRE ATT&CK),
and decide the best action.

Reply ONLY with valid JSON:
{{
  "action": "block_ip or escalate or monitor or ignore",
  "severity": "low or medium or high or critical",
  "mitre_tactics": ["list of relevant MITRE tactics"],
  "reason": "Your explanation",
  "recommended_steps": ["step 1", "step 2", "step 3"]
}}"""

        try:
            response = ai.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": f"You are a {persona}."},
                    {"role": "user",   "content": prompt}
                ],
                max_tokens=500,
                temperature=0
            )

            raw_text = response.choices[0].message.content.strip()
            # Strip markdown code fences if present (handles ```json\n...\n``` format)
            if "```" in raw_text:
                raw_text = raw_text.split("```")[1]
                if raw_text.lower().startswith("json"):
                    raw_text = raw_text[4:]
            raw_text = raw_text.strip()

            result = json.loads(raw_text)

            decision = {
                "action":    result.get("action",             "monitor"),
                "target":    finding["ioc"],
                "severity":  result.get("severity",           "unknown"),
                "reason":    result.get("reason",             ""),
                "steps":     result.get("recommended_steps",  []),
                "mitre":     result.get("mitre_tactics",      []),
                "timestamp": datetime.now().isoformat()
            }

        except Exception as e:
            print(f">> [{name}] GPT error: {e} — using fallback rules")

            if "kill chain" in finding["context"].lower():
                action = "escalate"
                reason = "Full attack chain confirmed"
            elif finding["ioc_type"] == "domain":
                action = "block_ip"
                reason = f"C2 domain: {finding['ioc']}"
            elif len(finding["matched_alerts"]) >= 2:
                action = "block_ip"
                reason = "Confirmed by multiple sources"
            else:
                action = "monitor"
                reason = "Insufficient evidence to block"

            decision = {
                "action":    action,
                "target":    finding["ioc"],
                "severity":  "high",
                "reason":    reason,
                "steps":     [],
                "mitre":     [],
                "timestamp": datetime.now().isoformat()
            }

        decisions.append(decision)

        print(f"\n{'='*55}")
        print(f"  ACTION   : {decision['action'].upper()}")
        print(f"  TARGET   : {decision['target']}")
        print(f"  SEVERITY : {decision['severity'].upper()}")
        print(f"  MITRE    : {', '.join(decision['mitre'])}")
        print(f"  REASON   : {decision['reason']}")
        print(f"  STEPS    :")
        for step in decision["steps"]:
            print(f"    → {step}")
        print(f"{'='*55}")

    # ── Save results to JSON so dashboard can read it ──
    soc_output = {
        "timestamp":       datetime.now().isoformat(),
        "decisions":       decisions,
        "analyzed_alerts": [
            {
                "source":      a["source"],
                "event_type":  a["event_type"],
                "src_ip":      a["src_ip"],
                "severity":    a["severity"],
                "mitre_tactic":a["mitre_tactic"],
                "correlated":  a["correlated"],
                "confidence":  a["confidence"],
                "timestamp":   a["timestamp"]
            }
            for a in analyzed_alerts
        ],
        "hunter_findings": hunter_findings,
        "stats": {
            "total_alerts":  len(analyzed_alerts),
            "critical":      sum(1 for a in analyzed_alerts if a["severity"] == "critical"),
            "blocked_ips":   sum(1 for d in decisions if d["action"] == "block_ip"),
            "kill_chains":   sum(1 for f in hunter_findings if "kill chain" in f["context"].lower())
        }
    }
    with open("/var/www/html/soc_results.json", "w") as f:
        json.dump(soc_output, f)
    print(f">> [{name}] Results saved to /var/www/html/soc_results.json")

    print(f">> [{name}] END — {len(decisions)} decisions made")
    State["decisions"] = decisions
    State["next"]      = "FINISH"
    State["phase"]     = "done"
    return State

# ─────────────────────────────────────────────
# Supervisor
# Routes between agents based on state
# ─────────────────────────────────────────────

def Supervisor(State, persona, name):
    """
    Controls which agent runs next.
    Reads State['next'] and routes accordingly.
    """
    current_round = State.get("round", 0) + 1

    if current_round >= 20:
        print(f">> [{name}] Max rounds hit — stopping")
        return {**State, "next": "FINISH", "round": current_round}

    next_agent = State.get("next", "Collector")
    phase      = State.get("phase", "collection")

    print(f"\n>> [{name}] Round {current_round} | Phase: {phase} | Routing to → {next_agent}")
    return {**State, "round": current_round}

# ─────────────────────────────────────────────
# Routing function
# ─────────────────────────────────────────────

def route_from_supervisor(State):
    nxt = State.get("next")
    if nxt == "FINISH":
        return END
    return nxt

# ─────────────────────────────────────────────
# Build Graph
# ─────────────────────────────────────────────

builder = StateGraph(State)

# ── Nodes ──────────────────────────────────────
node_supervisor   = partial(Supervisor,   persona="Project Manager",  name="Supervisor")
node_collector    = partial(Collector,    persona="Data Collector",   name="Collector")
node_analyst      = partial(Analyst,      persona="Alert Analyst",    name="Analyst")
node_hunter       = partial(Hunter,       persona="Threat Hunter",    name="Hunter")
node_orchestrator = partial(Orchestrator, persona="SOC Orchestrator", name="Orchestrator")

builder.add_node("Supervisor",   node_supervisor)
builder.add_node("Collector",    node_collector)
builder.add_node("Analyst",      node_analyst)
builder.add_node("Hunter",       node_hunter)
builder.add_node("Orchestrator", node_orchestrator)

# ── Edges ───────────────────────────────────────
builder.add_edge(START, "Supervisor")

builder.add_conditional_edges(
    "Supervisor",
    route_from_supervisor,
    {
        "Collector":    "Collector",
        "Analyst":      "Analyst",
        "Hunter":       "Hunter",
        "Orchestrator": "Orchestrator",
        END: END,
    }
)

builder.add_edge("Collector",    "Supervisor")
builder.add_edge("Analyst",      "Supervisor")
builder.add_edge("Hunter",       "Supervisor")
builder.add_edge("Orchestrator", "Supervisor")

graph = builder.compile()

# ─────────────────────────────────────────────
# Run — loops every 30 seconds (live monitoring)
# ─────────────────────────────────────────────

print("\n" + "="*60)
print("  MINI SOC — MULTI-AGENT SYSTEM")
print("  Defender : Ubuntu Server")
print("  Attacker : Kali Linux (friend's PC)")
print("  LLM      : ChatGPT (Orchestrator)")
print("="*60)

while True:
    result = graph.invoke({
        "raw_alerts":      [],
        "analyzed_alerts": [],
        "hunter_findings": [],
        "decisions":       [],
        "next":            "Collector",
        "phase":           "collection",
        "round":           0,
    }, config={"recursion_limit": 50})

    print(f"\n>> Scan complete — {len(result['decisions'])} decisions made")
    print(">> Waiting 30 seconds before next scan...\n")
    time.sleep(30)
