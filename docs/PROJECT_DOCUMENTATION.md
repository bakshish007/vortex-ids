# AegisCampus IDS — Lightweight Deterministic Intrusion Detection, DNS Exfiltration Analysis & Red-Team Simulation Suite

> **Final Year Academic Project Documentation (Problem Statement: CTBF-CS-03)**  
> *Note: Replace bracketed placeholders `[like this]` with your personal and institutional details before submission.*

---

<div align="center">

### **A PROJECT REPORT ON**

# **AEGISCAMPUS IDS: LIGHTWEIGHT DETERMINISTIC INTRUSION DETECTION SYSTEM WITH REAL-TIME DNS EXFILTRATION ANALYSIS & RED-TEAM VALIDATION SUITE**

Submitted in partial fulfillment of the requirements for the award of the degree of  
**[Bachelor of Technology / Bachelor of Engineering / B.Sc. / M.Sc. / MCA]**  
in  
**[CYBER SECURITY / COMPUTER SCIENCE & ENGINEERING]**

**Submitted By:**  
**[Student Full Name]**  
Roll Number / USN: **[Roll Number / USN]**

**Under the Guidance of:**  
**[Guide Name, Designation]**  
Department of **[Department Name]**

**[COLLEGE / UNIVERSITY NAME]**  
**[City, State — PIN Code]**  
**[Academic Year, e.g., 2025–2026]**

</div>

---

## CERTIFICATE

This is to certify that the project report entitled **"AegisCampus IDS: Lightweight Deterministic Intrusion Detection System with Real-Time DNS Exfiltration Analysis & Red-Team Validation Suite"** is a bonafide work carried out by **[Student Full Name]** (Roll No: **[Roll Number / USN]**) in partial fulfillment of the requirements for the award of the degree of **[Degree Name]** in **[Department Name]** at **[College / University Name]** during the academic year **[2025–2026]**.

| | |
| :--- | :--- |
| **Internal Guide** | **Head of the Department** |
| Name: **[Guide Name]** | Name: **[HOD Name]** |
| Designation: **[Designation]** | Department: **[Department Name]** |
| Signature: ______________________ | Signature: ______________________ |
| Date: __________________________ | Date: __________________________ |

**External Examiner:**  
Name: __________________________ &nbsp;&nbsp;&nbsp; Signature: __________________________ &nbsp;&nbsp;&nbsp; Date: __________________________

---

## DECLARATION

I hereby declare that the project work entitled **"AegisCampus IDS: Lightweight Deterministic Intrusion Detection System with Real-Time DNS Exfiltration Analysis & Red-Team Validation Suite"** submitted to **[College / University Name]** is an authentic record of work carried out under the supervision of **[Guide Name]**. The system architecture, implementation, testing, and validation reported in this document have not been submitted earlier for the award of any other degree or diploma.

**Date:** `[DD/MM/YYYY]`  
**Place:** `[City]`  
**Signature of Student:** __________________________  
**Name:** `[Student Full Name]` (`[Roll Number / USN]`)

---

## ACKNOWLEDGEMENT

I express my sincere gratitude to **[Guide Name]**, **[Designation]**, Department of **[Department Name]**, for continuous guidance, technical feedback, and encouragement throughout this project. I also thank **[HOD Name]**, Head of Department, and **[Principal / Dean Name]**, **[College / University Name]**, for providing the computing infrastructure and academic environment required to complete this work. Finally, I acknowledge the open-source communities behind Scapy, Node.js, Next.js, Nmap, and the UNSW/CSIRO Data61 research team whose foundational publication on real-time DNS exfiltration detection inspired the stateless DNS inspection module.

---

## ABSTRACT

Enterprise and university campus networks face severe visibility challenges caused by thousands of unmanaged student devices, dynamic Wi-Fi topologies, and heterogeneous lab equipment. Traditional enterprise Intrusion Detection Systems (IDS) and Security Information and Event Management (SIEM) platforms—such as Splunk, Suricata, and Zeek—require dedicated high-memory servers, complex container stacks, or expensive per-gigabyte licensing, making them impractical for resource-constrained campus gateways or edge nodes such as Raspberry Pi devices.

**AegisCampus IDS** addresses these constraints through a bare-metal, zero-Docker, four-tier cybersecurity platform engineered for deterministic, sub-millisecond threat detection and automated containment. At the network edge (`edge-agent/agent.py`), a lightweight Python sniffer pushes Berkeley Packet Filters (`tcp or udp or icmp or arp`) directly into the kernel socket to drop bulk traffic early and sustain a low CPU footprint (<10% target). Stateful sliding-window trackers detect SYN/XMAS/NULL/FIN/ACK scans, per-service brute-force attacks across 41 services, backdoor port probes, Layer-2 MAC/ARP spoofing, and volumetric floods (SYN, HTTP, UDP, ICMP, DNS).

In addition, the project implements a **Real-Time DNS Exfiltration and Tunneling Detection Engine** (`edge-agent/dns_detector.py`) modeled after the IEEE/IFIP IM 2019 UNSW/CSIRO research paper by Jawad Ahmed et al. It extracts 8 stateless Fully Qualified Domain Name (FQDN) attributes—including Shannon Entropy $H(X)$ and subdomain payload length—and evaluates them against a calibrated $0.54$ anomaly score threshold while pre-filtering 21 trusted enterprise domains.

Detected incidents flow over REST to a Node.js ingestion backend (`backend/server.js`) backed by an embedded JSON ring-buffer (`alerts.json`) with optional MongoDB support. Rather than relying on non-deterministic Generative AI—which introduces API latency, hallucination risk, and prompt-injection exposure—a **Deterministic Playbook Engine** (`backend/utils/playbook.js`) immediately compiles sanitized `iptables`, `arptables`, `conntrack`, and `ss` bash mitigation scripts. Analysts monitor alerts, telemetry graphs, and download mitigations or RFC 4180 CSV compliance reports from a real-time **Next.js 16.5.2 SOC Console** (`frontend/app/page.tsx`). Finally, a standalone **High-DPI Red-Team Attack Console** (`red-team/attacker_gui.py` + `red-team/console_ui.html`) launching in a crisp hardware-accelerated Chromium `--app` desktop window (with `--classic-tk` DPI-aware fallback) enables single-system live attack validation and teacher demonstrations.

---

## TABLE OF CONTENTS

1. [Chapter 1: Introduction](#chapter-1-introduction)
2. [Chapter 2: Literature Survey & Comparative Analysis](#chapter-2-literature-survey--comparative-analysis)
3. [Chapter 3: Software & Hardware Requirements Specification (SRS)](#chapter-3-software--hardware-requirements-specification-srs)
4. [Chapter 4: System Architecture & Design](#chapter-4-system-architecture--design)
5. [Chapter 5: Detailed Module Implementation](#chapter-5-detailed-module-implementation)
6. [Chapter 6: Installation, Execution & Live Teacher Demo Guide](#chapter-6-installation-execution--live-teacher-demo-guide)
7. [Chapter 7: System Testing & Verification Results](#chapter-7-system-testing--verification-results)
8. [Chapter 8: Conclusion & Future Scope](#chapter-8-conclusion--future-scope)
9. [Appendix A: Viva-Voce Questions & Model Answers](#appendix-a-viva-voce-questions--model-answers)
10. [Appendix B: References](#appendix-b-references)

---

## LIST OF ABBREVIATIONS

| Abbreviation | Full Form |
| :--- | :--- |
| **API** | Application Programming Interface |
| **ARP** | Address Resolution Protocol |
| **BPF** | Berkeley Packet Filter |
| **C2** | Command and Control |
| **CSV** | Comma-Separated Values (RFC 4180) |
| **CVE** | Common Vulnerabilities and Exposures |
| **DDoS / DoS** | Distributed Denial of Service / Denial of Service |
| **DET** | Data Exfiltration Toolkit |
| **DNS** | Domain Name System |
| **FQDN** | Fully Qualified Domain Name |
| **GUI** | Graphical User Interface |
| **ICMP** | Internet Control Message Protocol |
| **IDS** | Intrusion Detection System |
| **MITRE ATT&CK** | Adversarial Tactics, Techniques, and Common Knowledge |
| **NSE** | Nmap Scripting Engine |
| **PPS** | Packets Per Second |
| **RDP / SSH / SMB** | Remote Desktop Protocol / Secure Shell / Server Message Block |
| **SOC** | Security Operations Center |
| **TTL** | Time To Live |

---

## Chapter 1: Introduction

### 1.1 Background & Motivation
Educational institutions and medium-sized organizations operate open, highly dynamic networks where students, faculty, and IoT devices connect daily over campus Wi-Fi and Ethernet subnets. Because campus networks prioritize accessibility, attackers can probe internal services, run stealth reconnaissance scans (`nmap`), attempt credential brute-forcing against exposed SSH/RDP/database ports, poison Layer-2 ARP tables, or covertly exfiltrate sensitive records over UDP port 53 (DNS) without triggering traditional perimeter firewalls.

Commercial security tools often impose prohibitive resource and licensing demands. A practical campus IDS must run bare-metal on commodity hardware (such as a laptop or Raspberry Pi edge node), deliver real-time visibility to operators, produce safe and auditable mitigation commands, and include built-in red-team validation tools so security policies can be tested continuously.

### 1.2 Problem Statement (CTBF-CS-03)
To design and implement a **Lightweight, Deterministic Intrusion Detection System for Campus Networks & Resource-Constrained Edge Infrastructure** capable of:
1. Capturing and analyzing live network traffic with minimal CPU and memory overhead via kernel-level BPF filtering.
2. Detecting reconnaissance scans, brute-force attempts, volumetric floods, Layer-2 MAC/ARP spoofing, and covert DNS exfiltration/tunneling in real time.
3. Generating deterministic, auditable host-containment bash playbooks (`iptables`/`arptables`/`ss`) with **zero Generative AI** in the response path.
4. Visualizing telemetry, alerts, and DNS exfiltration metrics in a real-time SOC dashboard.
5. Providing a standalone Red-Team GUI and CLI suite for single-system end-to-end validation.

### 1.3 Objectives
- Build an autonomous Python edge sniffer (`agent.py`) supporting live hot-reloading of detection thresholds via `watchdog` and `rules.json`.
- Implement the 8-attribute stateless DNS exfiltration scoring algorithm (`dns_detector.py`) calibrated to academic benchmarks.
- Develop a zero-Docker Node.js + Socket.io backend (`server.js`) with embedded JSON persistence (`alerts.json`) and compliance CSV export.
- Build a dark-mode SOC console (`frontend/app/page.tsx`) displaying live alerts, mitigation scripts, edge CPU/RAM telemetry, and DNS anomaly breakdowns.
- Build a High-DPI Red-Team Attacker Console (`attacker_gui.py` + `console_ui.html`) with startup Nmap detection, 17 Nmap scan profiles, 13 traffic/flood profiles, and a DET-style DNS exfiltration generator.

### 1.4 Scope & Key Innovations
- **Zero-Docker / Bare-Metal Execution:** Runs directly on Windows, Linux, and Raspberry Pi without container daemons or mandatory external database servers.
- **Zero-GenAI Deterministic Playbooks:** Eliminates LLM inference latency, API downtime, prompt-injection risks, and hallucinated firewall commands.
- **Hot-Reloadable Rules Dictionary:** Editing `rules.json` updates thresholds, monitored ports, and whitelists in memory without restarting the sniffer.

---

## Chapter 2: Literature Survey & Comparative Analysis

### 2.1 Existing Platforms vs. AegisCampus IDS

| Feature / Criterion | Snort / Suricata | Enterprise SIEM (Splunk) | AegisCampus IDS (Proposed) |
| :--- | :--- | :--- | :--- |
| **Hardware Footprint** | Moderate to High (Multi-GB RAM for large rulesets) | Very High (Dedicated multi-core cluster) | **Ultra-Lightweight (<10% CPU target, Edge/Pi ready)** |
| **Deployment Model** | Native daemon / Docker / complex config | Heavy server / cloud SaaS | **Bare-Metal Zero-Docker (Native JSON store)** |
| **Rule Updates** | Often requires service reload/restart | Indexer restart / app config | **Instant Watchdog hot-reload (`rules.json`)** |
| **DNS Exfiltration** | Signature/regex rules or external scripts | Post-ingestion log correlation | **Real-time 8-attribute stateless entropy & scoring** |
| **Response Output** | Alert logs / inline IPS drop | Dashboards / external SOAR | **Instant deterministic `iptables`/`arptables` `.sh` scripts** |
| **Built-in Validation** | External tools required | Separate red-team tooling | **Integrated HiDPI Attack Console + Nmap + CLI suite** |

### 2.2 Research Basis: Real-Time DNS Exfiltration Detection
Firewalls routinely allow outbound UDP port 53 traffic because DNS is critical for network operation. Attackers exploit this trust by encoding stolen data (such as credit card numbers or credentials) or C2 commands into subdomain labels (`<encoded-data>.attacker.com`).

Following Jawad Ahmed et al. (*"Real-Time Detection of DNS Exfiltration and Tunneling from Enterprise Networks"*, IEEE/IFIP IM 2019, UNSW & CSIRO Data61):
- **Stateless Attributes:** Computing per-packet FQDN features avoids maintaining per-host/per-domain time-series state across 10 Gbps links (~54 µs feature extraction in the paper's benchmark).
- **Key Discriminators:** Benign domains average shorter lengths and lower entropy, whereas encrypted/encoded exfiltration subdomains (such as DET toolkit AES-256 chunks) exhibit elevated Shannon Entropy ($3.23$–$4.58+$), longer FQDNs ($33$–$218$ chars), longer subdomains ($20$–$205$ chars), and long labels (up to $63$ chars).
- **Trusted Whitelist Pre-Filtering:** Trusted high-volume or disposable-label security domains (e.g., `akadns.net`, `googleapis.com`, `sophosxl.net`, `in-addr.arpa`, `mcafee.com`, `spamhaus.org`) are pre-filtered to prevent false positives.

### 2.3 Rationale for Zero Generative AI in Threat Mitigation
Using LLMs inside an automated intrusion response path introduces:
1. **Unpredictable Latency:** Multi-second cloud round-trips during active SYN/UDP floods.
2. **Hallucination Risk:** Incorrect `iptables` flags can lock administrators out of switches or fail to block the attacker.
3. **Adversarial Prompt Injection:** Crafted packet payloads (e.g., HTTP headers or DNS labels) could manipulate LLM reasoning.

AegisCampus strictly separates detection/mitigation from GenAI by mapping sanitized IPv4 addresses and verified attack classes through deterministic templates (`backend/utils/playbook.js`).

---

## Chapter 3: Software & Hardware Requirements Specification (SRS)

### 3.1 Functional Requirements
- **FR-1 (Packet Capture & Filtering):** The edge agent shall capture TCP, UDP, ICMP, and ARP frames using kernel-level BPF filters on a specified interface (e.g., `Wi-Fi`, `eth0`, `wlan0`).
- **FR-2 (Multi-Vector Anomaly Detection):** The edge agent shall detect SYN/XMAS/NULL/FIN/ACK scans, per-service brute force, suspicious/backdoor port access, SYN/HTTP/UDP/ICMP/DNS floods, MAC/ARP spoofing, and DNS exfiltration.
- **FR-3 (Dynamic Rule Hot-Reload):** Modifying `edge-agent/rules.json` shall update in-memory detection thresholds automatically via `watchdog`.
- **FR-4 (Alert Ingestion & Playbook Generation):** The backend shall validate incoming alerts (`POST /api/alerts`), assign severity, generate sanitized bash mitigation scripts, persist alerts to `alerts.json` (or MongoDB if `MONGO_URI` is provided), and broadcast `new_alert` over Socket.io.
- **FR-5 (SOC Console & Compliance Export):** The web UI shall stream live alerts and edge telemetry (`cpuUsage`, `ramUsage`), filter alerts, download `.sh` mitigation scripts, and export 24-hour RFC 4180 CSV reports (`GET /api/reports/csv`).
- **FR-6 (Red-Team Validation GUI):** A High-DPI desktop console (`red-team/attacker_gui.py` + `red-team/console_ui.html`) shall check Nmap availability at startup, target the local or configured IP, and trigger scan/traffic/DNS exfil vectors through the local Edge Agent or backend.

### 3.2 Non-Functional Requirements
- **Performance:** Edge sniffer CPU utilization below 10% on standard campus nodes / Raspberry Pi class hardware; cooldown suppression (`30s` default per IP/attack) prevents backend flooding during bursts.
- **Reliability:** Graceful fallback to `--demo` mode if raw socket capture fails or Scapy/admin permissions are unavailable; zero-Docker native execution with embedded JSON persistence (up to 500 alerts in ring buffer).
- **Security:** `sanitizeIp()` strips non-IPv4 characters before interpolating IPs into bash playbooks, preventing command injection.

### 3.3 Hardware & Software Requirements

| Layer | Minimum Hardware | Software & Dependencies |
| :--- | :--- | :--- |
| **Edge Sniffer (`edge-agent/`)** | Raspberry Pi 3/4 or x86_64 PC, 1 GB RAM, NIC (Wi-Fi/Ethernet) | Python 3.9+, `scapy>=2.5.0`, `requests>=2.31.0`, `psutil>=5.9.8`, `watchdog>=4.0.0`, Npcap (Windows) / libpcap (Linux) |
| **Backend Hub (`backend/`)** | Dual-core CPU, 512 MB RAM | Node.js 18/20+, `express ^5.3.0`, `socket.io ^4.8.4`, `mongoose ^8.24.7`, `cors ^2.8.6`, `json2csv ^6.0.0-alpha.2` |
| **SOC Dashboard (`frontend/`)** | Modern Browser + Node.js runtime | Next.js `16.5.2` (Turbopack), React `19.3.0`, Tailwind CSS `v4`, `recharts ^3.10.1`, `socket.io-client ^4.8.4`, `lucide-react ^1.65.0`, `date-fns ^4.4.0` |
| **Red-Team GUI (`red-team/`)** | Workstation with display (Windows/Linux/macOS) | Python 3.9+ standard library (`http.server`, `socket`, `subprocess`, `tkinter` fallback), Microsoft Edge / Chrome (`--app` window), optional `nmap` binary (e.g., Nmap 7.80+) |

---

## Chapter 4: System Architecture & Design

### 4.1 High-Level Four-Tier Architecture

```mermaid
flowchart TD
    subgraph Attacker_Workstation ["1. Red-Team Validation Tier"]
        GUI["HD Attacker Console - attacker_gui.py"]
        CLI["CLI Attack Simulator - simulate-attacks.py"]
        NMAP["Nmap Binary - Optional Live Subprocess"]
        GUI -->|"Live TCP/UDP/DNS Probes"| NET["Target Local IP / Campus LAN"]
        GUI -->|"Direct Alert Fallback"| REST["Express Ingestion API - Port 3001"]
        CLI -->|"Simulated Payloads"| REST
        NMAP -->|"Live Scans"| NET
    end

    subgraph Edge_Node ["2. Campus Edge Sniffer Tier"]
        NET --> NIC["Network Interface - Wi-Fi / eth0 / wlan0"]
        NIC -->|"Raw Frames"| BPF["Kernel BPF Filter - tcp or udp or icmp or arp"]
        BPF -->|"Filtered Packets"| SNIFFER["Stateful Sniffer - agent.py"]
        SNIFFER -->|"UDP/53 Query"| DNSMOD["DNS Exfil Detector - dns_detector.py"]
        RULES["Dynamic rules.json - Watchdog Hot-Reload"] -.->|"In-Memory Rules"| SNIFFER
        SYS["psutil Telemetry Worker - 3s Interval"] -->|"POST /api/telemetry"| REST
        SNIFFER -->|"POST /api/alerts"| REST
    end

    subgraph Backend_Tier ["3. Central Ingestion & Playbook Tier"]
        REST --> PLAYBOOK["Deterministic Playbook Engine - playbook.js"]
        PLAYBOOK --> STORE[("Embedded alerts.json / Optional MongoDB")]
        REST -->|"new_alert & system_metrics"| SOCKET["Socket.io Real-Time Hub"]
        REST --> CSV["RFC 4180 Compliance Reporter - /api/reports/csv"]
    end

    subgraph SOC_Tier ["4. Next.js SOC Presentation Tier (Port 3000)"]
        SOCKET --> UI["Enterprise Dark SOC Console - page.tsx"]
        UI --> FEED["Live Threat Stream & Filters"]
        UI --> INSPECTOR["Bash Mitigation Viewer & .sh Downloader"]
        UI --> DNSPANEL["DNS Exfiltration Telemetry Card"]
        UI --> CHART["Live Edge CPU/RAM Recharts Graph"]
    end
```

### 4.2 Repository Structure

```text
d:\ids\
├── backend/
│   ├── package.json             # Node dependencies & npm test/start scripts
│   ├── server.js                # Express REST API, Socket.io hub, embedded JSON store
│   ├── test_integration.js      # Automated ephemeral-port integration test suite
│   ├── models/
│   │   ├── Alert.js             # Mongoose Alert schema
│   │   └── Telemetry.js         # Mongoose Telemetry schema (CPU, RAM, PPS, connections)
│   ├── utils/
│   │   └── playbook.js          # Deterministic iptables/arptables/ss mitigation generator
│   └── data/
│       └── alerts.json          # Persistent embedded alert store (max 500 records)
├── edge-agent/
│   ├── requirements.txt         # scapy, requests, psutil, watchdog
│   ├── agent.py                 # Kernel BPF sniffer, multi-vector trackers, telemetry loop
│   ├── dns_detector.py          # 8-attribute stateless DNS exfiltration scorer
│   └── rules.json               # Dynamic thresholds, ports, scan profiles & whitelists
├── frontend/
│   ├── package.json             # Next.js 16.5.2, React 19.3.0, Tailwind v4, Recharts
│   ├── next.config.ts           # cacheComponents, partialPrefetching, experimental.agentUpgrade
│   ├── tailwind.config.ts       # Dark zinc-950 SOC styling config
│   └── app/
│       ├── layout.tsx           # Root Next.js layout
│       ├── globals.css          # Tailwind v4 import & custom SOC scrollbars
│       └── page.tsx             # Main 3-column SOC Console UI
├── red-team/
│   ├── attacker_gui.py          # HiDPI Attack Console Engine & Edge/Chrome --app launcher
│   ├── console_ui.html          # Hardware-accelerated dark cybersecurity command-center UI
│   ├── rules.json               # Synchronized rules, 17 scan profiles & 13 traffic vectors
│   ├── simulate-attacks.py      # Cross-platform CLI simulator (scan, ssh, rdp, mac, dns_exfil)
│   ├── trigger-port-scan.sh     # Bash/Nmap/Netcat port scan trigger
│   ├── trigger-brute-force.sh   # Bash/hping3/Netcat SSH brute force trigger
│   └── trigger-mac-spoof.sh     # Bash MAC/ARP spoofing trigger
├── docs/
│   ├── PROJECT_DOCUMENTATION.md # Complete Markdown project report
│   └── PROJECT_DOCUMENTATION.html # Print-ready / PDF-exportable HTML academic report
├── start-system.bat             # Windows CMD 1-click launcher
├── start-system.ps1             # Windows PowerShell 1-click launcher
├── start-system.sh              # Linux / Raspberry Pi 1-click launcher
├── LICENSE                      # MIT License
└── README.md                    # Project overview & quick start
```

### 4.3 Data Models & Persistence
- **Embedded JSON Store (`backend/data/alerts.json`):** Stores up to `500` most recent alerts in a LIFO array; works immediately with zero database installation. If `MONGO_URI` is configured and reachable, `server.js` persists documents using Mongoose (`Alert.js` and `Telemetry.js`) and falls back transparently to `alerts.json` on failure.
- **Alert Document Schema:** `_id`, `sourceIp`, `targetPort`, `attackType`, `severity` (`CRITICAL | HIGH | MEDIUM | LOW`), `mitigationScript`, `details` (mixed metadata such as `uniquePortsHit`, `entropy`, `anomalyScore`), and `timestamp`.

---

## Chapter 5: Detailed Module Implementation

### 5.1 Edge Sniffer Daemon (`edge-agent/agent.py`)
1. **Kernel BPF Filtering:** Deploys `"tcp or udp or icmp or arp"` via Scapy `sniff(...)` with smart interface resolution (`resolve_interface`) supporting exact or partial adapter names (e.g., `-i "Wi-Fi"`, `-i wlan0`). Includes `--list-interfaces` and `--demo` CLI options.
2. **Stateful Detection Algorithms:**
   - **MAC Spoofing / ARP Poisoning:** Tracks `ip -> mac` mappings (`ip_mac_tracker`) across `ARP` reply (`op == 2`) and `Ether` frames; triggers `CRITICAL` alert if an IP changes its hardware MAC address.
   - **TCP Stealth Flag Scans:** Inspects raw TCP flags (`FIN|PSH|URG == 0x29` for XMAS, `0x00` for NULL, `0x01` for FIN, `0x10` across ports for ACK firewall mapping).
   - **TCP SYN Detectors:**
     - *Suspicious / Backdoor Ports:* Immediate alert against 63 backdoor ports (`4444`, `31337`, `54321`, `6667`, etc.).
     - *Instant-Alert Service Probes:* Immediate alert against 14 high-risk ports (`23`, `135`, `137`–`139`, `161`, `445`, `1433`, `3389`, `4444`, `5900`, `6667`, `31337`, `54321`).
     - *Per-Service Brute Force:* Tracks sliding-window SYN rates per `(src_ip, dst_port)` across 41 services (`SSH`, `FTP`, `RDP`, `MySQL`, `PostgreSQL`, `MongoDB`, `Redis`, etc.).
     - *High-Frequency Port Scan:* Counts distinct destination ports per `src_ip` within `port_scan_window_seconds` (`2.0s`, threshold `15`).
     - *SYN Flood & HTTP Flood:* Tracks raw SYN rate (`50` in `2.0s`) and HTTP-port burst rate (`20` in `5.0s` on ports `80, 443, 8000, 8008, 8080, 8443`).
   - **UDP & ICMP Floods / Sweeps:** Sliding-window rate checks for ICMP (`10` in `3.0s`), UDP flood (`30` in `3.0s`), UDP port sweep (`15` distinct ports in `2.0s`), and DNS flood (`20` in `5.0s`).
3. **Cooldown & Hot-Reload:** `cooldown_tracker` suppresses duplicate `(source_ip, attack_type)` alerts for `30s`. `RulesFileHandler` (Watchdog `on_modified`, `on_created`, `on_moved`) hot-reloads `rules.json` safely under `threading.RLock()`.
4. **Hardware Telemetry Thread:** `telemetry_worker()` samples `psutil.cpu_percent`, `psutil.virtual_memory().percent`, `packetsPerSec`, and `activeConnections` every `3s` and posts to `/api/telemetry`.

### 5.2 Real-Time DNS Exfiltration & Tunneling Engine (`edge-agent/dns_detector.py`)
Implements the stateless 8-attribute detector from Ahmed et al. (2019):
- **8 Extracted FQDN Attributes (`extract_dns_attributes`):**
  1. `fqdn_chars_count` (Weight `0.18`, escalates $\ge 55$ up to $120$)
  2. `subdomain_chars_count` (Weight `0.22`, escalates $\ge 30$ up to $90$)
  3. `uppercase_chars_count` & 4. `numerical_chars_count` (Combined encoding weight `0.05` for $\ge 5$ to $\ge 12$ chars)
  5. `entropy` — Shannon Entropy $H(X) = -\sum p(x)\log_2 p(x)$ (Weight `0.24`, escalates $\ge 3.2$ up to $4.0$)
  6. `num_labels` (Weight `0.05`, $\ge 4$ labels)
  7. `label_max_chars` (Weight `0.16`, escalates $\ge 28$ up to $50$)
  8. `label_avg_chars` (Weight `0.10`, escalates $\ge 15$ up to $25$)
- **Whitelist Bypass (`TRUSTED_DOMAINS` + `trusted_dns_whitelist`):** 21 pre-filtered trusted domains (e.g., `akadns.net`, `googleapis.com`, `gstatic.com`, `in-addr.arpa`, `mcafee.com`, `onmicrosoft.com`, `senderbase.org`, `sophosxl.net`, `spamhaus.org`, `spotify.com`, `google.com`, `apple.com`, `microsoft.com`, `amazonaws.com`, `github.com`) return a benign baseline score of `0.15`.
- **Decision Rule:** Any non-whitelisted query scoring $\ge 0.54$ (`dns_exfiltration_anomaly_threshold`) raises a `CRITICAL` alert (`DNS Data Exfiltration / Tunneling`).

### 5.3 Dynamic Rules Dictionary (`edge-agent/rules.json` & `red-team/rules.json`)
- **30+ Detection Thresholds** (sliding windows and limits for scans, brute force, floods, stealth scans, fragmentation, and cooldown).
- **17 Scan Profiles (`SCAN-00` to `SCAN-16`):** `DNS_EXFILTRATION_TUNNELING`, `SYN_STEALTH`, `TCP_CONNECT`, `FIN_SCAN`, `XMAS_SCAN`, `NULL_SCAN`, `ACK_SCAN`, `UDP_SCAN`, `PING_SWEEP`, `OS_DETECT`, `VERSION_DETECT`, `AGGRESSIVE_SCAN`, `VULN_SCAN`, `FAST_PORT_SCAN`, `FULL_PORT_SCAN`, `SMB_ETERNALBLUE_PROBE`, `HTTP_SHELLSHOCK_PROBE`.
- **13 Simulated Traffic Profiles:** `SSH_BRUTE_FORCE`, `RDP_DESKTOP_PROBE`, `FTP_BRUTE_FORCE`, `MYSQL_BRUTE_FORCE`, `REDIS_UNAUTH_PROBE`, `SYN_FLOOD`, `UDP_FLOOD`, `ICMP_ECHO_FLOOD`, `HTTP_GET_FLOOD`, `SLOWLORIS_ATTACK`, `MAC_SPOOF_ARP_POISON`, `REVERSE_SHELL_PROBE`, `LOG4SHELL_EXPLOIT`.
- **Port Dictionaries:** `125` monitored ports, `41` brute-force service ports, `14` instant-alert trigger ports, and `63` suspicious/backdoor ports.

### 5.4 Backend API & Playbook Engine (`backend/`)

#### Deterministic Playbook Mapping (`backend/utils/playbook.js`)
Every IPv4 address passes through `sanitizeIp()` before generating bash containment rules (`iptables`, `arptables`, `ip neigh`, `conntrack`, `ss`, `sysctl`):
- **DNS Exfiltration / Tunneling (`CRITICAL`):** Drops UDP/TCP port 53 traffic (`INPUT`/`FORWARD`) and kills active DNS sockets (`ss -K dst :53`).
- **Floods / DoS (`CRITICAL`/`HIGH`):** Enables `net.ipv4.tcp_syncookies=1`, inserts top-priority `iptables -I INPUT 1 -s <IP> -j DROP`, and clears `conntrack`.
- **Exploitation / EternalBlue / C2 (`CRITICAL`):** Blocks bidirectional (`INPUT`, `OUTPUT`, `FORWARD`) traffic and terminates live TCP sockets.
- **Port Scans (`CRITICAL`/`MEDIUM`/`LOW`):** Drops offending host with rate-limited `LOG` prefix `AEGIS-QUARANTINE-SCAN: `.
- **Brute Force / RDP (`HIGH`/`MEDIUM`):** Blocks targeted service port using `iptables -m recent` hitlist or `--reject-with tcp-reset` for RDP (`3389`).
- **MAC Spoofing / ARP Poisoning (`CRITICAL`):** Blocks `arptables` ingress, invalidates kernel neighbor cache (`ip neigh replace`), and drops IP traffic.

#### Backend REST & WebSocket Specification (`backend/server.js`)

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Returns uptime, storage engine (`Embedded JSON Store` or `MongoDB`), connected SOC clients, and persisted alert count. |
| `POST` | `/api/alerts` | Ingests alert, generates deterministic playbook, persists to `alerts.json`/MongoDB, and emits `new_alert`. |
| `GET` | `/api/alerts` | Retrieves up to 50 most recent alerts. |
| `POST` | `/api/telemetry` | Ingests edge metrics (`cpuUsage`, `ramUsage`, `packetsPerSec`, `activeConnections`), stores in rolling history, and broadcasts `system_metrics`. |
| `GET` | `/api/telemetry` | Returns up to 25 recent telemetry points for dashboard hydration. |
| `GET` | `/api/reports/csv` | Exports last 24h alerts (or up to 100 recent if empty) as an RFC 4180 CSV download (`json2csv`). |

### 5.5 Next.js SOC Dashboard (`frontend/app/page.tsx`)
Built on **Next.js 16.5.2 (Turbopack)** and **React 19.3.0** with a dark `zinc-950` console aesthetic:
- **Centered Header Status Bar:** Displays live Socket.io connection state (`HUB CONNECTED` / `HUB OFFLINE`), incident counters (`TOTAL`, `CRIT`, `HIGH`), and `EXPORT 24H REPORT (CSV)`.
- **Column 1 — Live Threat Stream:** Real-time Socket.io ticker with search filtering by IP, attack type, severity, or port.
- **Column 2 — Deterministic Playbook Inspector:** Shows alert summary, conditional **DNS Exfiltration Telemetry Card** (FQDN, Anomaly Score $\ge 0.54$, Shannon Entropy $H(X)$, Subdomain Length, Max Label Length), and syntax-highlighted bash script viewer with `COPY` and `DOWNLOAD .SH SCRIPT` buttons.
- **Column 3 — Live Edge Telemetry:** KPI cards for `AGENT CPU` (`<10% TARGET`) and `MEMORY`, plus a real-time Recharts `LineChart` (`0–100%` domain) plotting the 25 latest samples.

### 5.6 Red-Team Validation Suite (`red-team/`)
- **HiDPI Red-Team Attacker Console (`red-team/attacker_gui.py` & `red-team/console_ui.html`):**
  - **Startup Nmap Environment Inspector (`inspect_nmap_installation`):** Checks `PATH` and Windows Nmap directories, displays a green `✅ NMAP INSTALLED` banner with version/path (or red `❌ NMAP NOT DETECTED` banner with download button and API simulation fallback).
  - **Target Controls:** Auto-detects the active local IP via UDP socket probe, with 1-click `Local IP` and `Loopback (127.0.0.1)` presets, `Emit Real Socket Probes`, `Route via Edge Agent (1-PC Mode)`, `Rotate Lab Src IPs`, `RUN ALL SCANS`, and `STOP ALL`.
  - **4 Functional Tabs:**
    1. *Nmap Scan Profiles* (17 profiles loaded dynamically from `rules.json`, single scan & `Burst ×3`)
    2. *Traffic Patterns & Floods* (13 vectors loaded from `rules.json`, single trigger & `Flood Burst ×5`)
    3. *DNS Exfiltration (UNSW Paper)* (DET-style payload generator for credit card PANs, hashes, source code, or AES streams; computes live Shannon entropy and anomaly score; sends real RFC 1035 DNS A-record UDP queries to port 53; includes benign whitelisted query test)
    4. *Cataloged Rules.json* (Live JSON viewer with `Reload rules.json`)
- **CLI & Shell Simulators:** `simulate-attacks.py` (`--attack scan|ssh|rdp|mac|dns_exfil`, `--all`, `--telemetry`) and Linux bash scripts (`trigger-port-scan.sh`, `trigger-brute-force.sh`, `trigger-mac-spoof.sh`).

---

## Chapter 6: Installation, Execution & Live Teacher Demo Guide

### 6.1 Prerequisites Installation
1. **Backend & Frontend (Node.js 18/20+):**
   ```bash
   cd d:\ids\backend
   npm install
   cd ..\frontend
   npm install
   ```
2. **Edge Agent & Red-Team (Python 3.9+):**
   ```bash
   cd d:\ids\edge-agent
   pip install -r requirements.txt
   ```
   - *Windows Live Sniffing:* Install **Npcap** (with WinPcap API-compatible mode enabled) and optionally **Nmap** (`https://nmap.org/download.html`).

### 6.2 Starting the Complete System (Single-System Showcase)
- **Option A — 1-Click All-in-One Launcher (Windows — Recommended for College Demo):**
  Double-click `start-system.bat` or run `.\start-system.ps1`. This automatically launches **all 4 components on one laptop**:
  1. Backend API & Socket Hub (`:3001`)
  2. Next.js SOC Dashboard (`:3000`, opened in browser)
  3. Edge Sniffer Agent (`python agent.py --single-system` — monitors active local NICs + local sensor bridge on `127.0.0.1:55140`)
  4. Red-Team Attack GUI (`python attacker_gui.py` — pre-configured with **`Route via Edge Agent (1-PC Mode)`** checked so attacks pass through `agent.py` detection rules and `dns_detector.py` live!)
- **Option B — 1-Click Launcher (Linux / Raspberry Pi):**
  ```bash
  chmod +x start-system.sh && ./start-system.sh
  ```
- **Option C — Manual Multi-Terminal Startup:**
  - *Terminal 1 (Backend, Port 3001):* `cd d:\ids\backend && npm start`
  - *Terminal 2 (Frontend, Port 3000):* `cd d:\ids\frontend && npm run dev`
  - *Terminal 3 (Edge Agent):*
    - Single-System Mode (1 Laptop): `cd d:\ids\edge-agent && python agent.py --single-system`
    - 2-System Wi-Fi capture (Administrator terminal on Windows): `cd d:\ids\edge-agent && python agent.py -i "Wi-Fi"`
    - Linux capture: `cd edge-agent && sudo python3 agent.py -i wlan0`
    - Demo loop: `cd d:\ids\edge-agent && python agent.py --demo`
  - *Terminal 4 (Red-Team GUI):* `cd d:\ids\red-team && python attacker_gui.py`

### 6.3 5-Minute Live Demonstration Script for Teachers
1. **Show Architecture & Zero-Docker Setup:** Open `http://localhost:3000` and point out `HUB CONNECTED`, live edge CPU/RAM telemetry (<10% CPU), and zero external database/Docker dependency.
2. **Demonstrate Nmap Environment Check & Recon:** Open `attacker_gui.py`, highlight the green `✅ NMAP INSTALLED` banner, select **TCP SYN Stealth Scan** (`-sS`), and click `▶ Run Scan`. Show the alert appearing instantaneously in the SOC Dashboard with its generated `iptables` bash script.
3. **Demonstrate DNS Exfiltration Detection (Research Paper Implementation):** Switch to the **DNS Exfiltration (UNSW Paper)** tab in `attacker_gui.py`. Click **`▶ Emit Malicious DNS Exfil Query`** (show Entropy $>3.2$, Subdomain Length, and Score $\ge 0.54$), then click **`✔ Send Benign Whitelisted Query`** (`mail.google.com`, Score `0.15`) to prove low false alarms. Inspect the orange **DNS Exfiltration** card on the SOC Dashboard.
4. **Demonstrate Watchdog Hot-Reload & Compliance Export:** Edit `port_scan_threshold` in `edge-agent/rules.json`, observe `[AEGIS-EDGE] ⚡ Detected live change in rules.json` without restarting the agent, and click **EXPORT 24H REPORT (CSV)** to download the audit log.

---

## Chapter 7: System Testing & Verification Results

All system modules were tested after final integration:

| Test Suite | Command / Method | Observed Result |
| :--- | :--- | :--- |
| **Backend Integration Suite** | `npm test` (`backend/test_integration.js`) | **PASSED:** Verified `GET /api/health`, `POST /api/alerts` (Port Scan `CRITICAL`, SSH Brute Force `HIGH`, DNS Exfiltration `CRITICAL`, SYN Flood `CRITICAL`), `POST/GET /api/telemetry`, `GET /api/alerts`, and `GET /api/reports/csv` (`text/csv`). |
| **Edge Agent Synthetic Packet Tests** | `agent.process_packet(...)` with Scapy frames | **PASSED:** All 8 synthetic triggers verified (`XMAS Scan`, `NULL Scan`, `FIN Scan`, `High-Frequency Port Scan`, `Suspicious Port Access`, `SSH Brute Force`, `ICMP Echo Flood`, `DNS Data Exfiltration / Tunneling`, `MAC Spoofing`). |
| **DNS Exfiltration Scoring** | `dns_detector.evaluate_dns_query(...)` | **PASSED:** Benign `www.google.com` scored `0.15` (`False`); synthetic DET query (`badactor.io`, Entropy `5.1977`, Subdomain Len `67`) scored `0.6876` (`True`, $\ge 0.54$). |
| **Red-Team GUI Lifecycle** | `RedTeamApp()` initialization, `_reload_rules()`, `_generate_exfil_sample()`, Nmap inspection | **PASSED:** Detected `Nmap version 7.80`, loaded `17` scan profiles and `13` simulated traffic vectors from `rules.json`, and generated valid RFC 1035 exfil FQDNs. |
| **Frontend Typecheck & Build** | `npx tsc --noEmit` & `npm run build` (`Next.js 16.5.2`) | **PASSED:** Zero TypeScript errors; static routes `/` and `/_not-found` built cleanly. |

---

## Chapter 8: Conclusion & Future Scope

### 8.1 Conclusion
**AegisCampus IDS** successfully demonstrates that enterprise-grade network intrusion detection, covert DNS exfiltration analysis, and automated containment can be achieved without expensive SIEM hardware, Docker orchestration, or unreliable Generative AI APIs. By combining kernel-level BPF filtering, stateful rule hot-reloading, the stateless 8-attribute UNSW/CSIRO DNS anomaly model, deterministic `iptables`/`arptables` playbooks, and a unified Red-Team desktop console, the system provides a complete, auditable security defense and validation platform suitable for single-laptop demos and campus networks.

### 8.2 Future Scope
1. **Inline IPS Mode / Automated Enforcement:** Optional SSH/Netconf agent integration to push generated `iptables` rules directly to OpenWrt/Linux campus routers upon analyst approval.
2. **Trained Isolation Forest (iForest) Pickle Model:** Extend `dns_detector.py` from calibrated heuristic weights to a `scikit-learn` iForest binary (`n_estimators=2`, `max_samples=18`, `contamination=0.02`) trained on Majestic Million benign datasets.
3. **Encrypted DNS (DoH / DoT) & IPv6 Flow Support:** Correlate SNI/packet-timing metadata where DNS queries are encrypted over TLS/HTTPS.
4. **Role-Based Access Control (RBAC) & Multi-Node Fleet View:** Add SOC analyst authentication and multi-sensor aggregation across multiple campus buildings.

---

## Appendix A: Viva-Voce Questions & Model Answers

1. **Q: Why does AegisCampus avoid Generative AI (LLMs) in the mitigation path?**  
   **A:** LLMs introduce multi-second cloud latency, hallucinated command flags, recurring API costs, and prompt-injection risks from attacker-controlled payloads. Our deterministic playbook engine (`backend/utils/playbook.js`) sanitizes the IP and maps verified threats to audited bash rules in under a millisecond.

2. **Q: What is BPF and why is it critical for <10% CPU usage?**  
   **A:** Berkeley Packet Filter (BPF) compiles packet-matching rules (`tcp or udp or icmp or arp`) directly inside the OS kernel socket before packets are copied to Python user space, preventing unnecessary memory allocation and Python object creation on bulk traffic.

3. **Q: How does your system detect DNS Exfiltration in real time without storing per-host history?**  
   **A:** Based on the UNSW/CSIRO IFIP IM 2019 paper, `dns_detector.py` extracts 8 stateless attributes from each single FQDN (character length, subdomain length, uppercase count, numeric count, Shannon entropy, label count, max label length, average label length), pre-filters 21 trusted domains, and flags queries exceeding the `0.54` anomaly score threshold.

4. **Q: What is Shannon Entropy and what values indicate DNS tunneling?**  
   **A:** Shannon Entropy $H(X) = -\sum p(x)\log_2 p(x)$ measures randomness/uncertainty in a domain string. Normal readable domains typically score lower, whereas encrypted/Base64-encoded exfiltration subdomains exhibit high randomness ($>3.2$, typically $3.23$–$4.58+$).

5. **Q: How does `rules.json` hot-reloading work without restarting the agent?**  
   **A:** `edge-agent/agent.py` uses Python's `watchdog` `Observer` (`RulesFileHandler`) to listen for file modification/creation/move events on `rules.json` and atomically merges updated rules under a reentrant `threading.RLock()`.

6. **Q: How do you prevent alert storms when an attacker floods thousands of packets?**  
   **A:** `post_alert()` maintains a `(source_ip, attack_type)` `cooldown_tracker` enforcing a configurable `30`-second suppression window, preventing backend and WebSocket saturation.

7. **Q: How do you prevent command injection in generated bash mitigation scripts?**  
   **A:** `sanitizeIp()` in `playbook.js` strips every character except digits and dots (`/[^0-9.]/g`) before interpolating the IP into `iptables`/`arptables`/`ss` commands.

8. **Q: Why does the project work without Docker or MongoDB installed?**  
   **A:** `backend/server.js` uses a native embedded JSON ring-buffer store (`backend/data/alerts.json`, holding up to 500 alerts) when `MONGO_URI` is unset or unreachable, eliminating container/DB setup overhead.

9. **Q: What happens in the Red-Team GUI if Nmap is not installed on the evaluator's laptop?**  
   **A:** At startup, `inspect_nmap_installation()` checks `PATH` and standard Nmap directories. If missing, it displays a red status banner with a download link and gracefully executes synthetic TCP/UDP socket probes plus local routing so testing is never blocked.

10. **Q: How does the agent detect XMAS, NULL, and FIN stealth scans?**  
    **A:** In `agent.py`, raw TCP control flag integers are inspected: `0x29` (`FIN+PSH+URG`) detects XMAS scans, `0x00` detects NULL scans, and `0x01` detects FIN-only scans—even though they omit the `SYN` bit.

11. **Q: How do you run the entire project on a single laptop vs. two systems?**  
    **A:** Run `start-system.bat` (or `.\start-system.ps1` / `./start-system.sh`) to start all 4 tiers in Single-System Mode (`agent.py --single-system` + `attacker_gui.py` with `Route via Edge Agent (1-PC Mode)`). For a 2-system deployment, run `python agent.py -i "Wi-Fi"` (or `sudo python3 agent.py -i wlan0`) on the sensor node.

---

## Appendix B: References

1. **Jawad Ahmed, Hassan Habibi Gharakheili, Qasim Raza, Craig Russell, and Vijay Sivaraman**, *"Real-Time Detection of DNS Exfiltration and Tunneling from Enterprise Networks"*, 2019 IFIP/IEEE International Symposium on Integrated Network Management (IM 2019), pp. 649–653.
2. **MITRE ATT&CK® Framework** — Enterprise Techniques (`T1046` Network Service Discovery, `T1110` Brute Force, `T1498` Network DoS, `T1048.003` Exfiltration Over Unencrypted Non-C2 Protocol, `T1557.002` ARP Cache Poisoning). https://attack.mitre.org/
3. **Scapy Documentation** — Packet Crafting and BPF Sniffing for Python. https://scapy.net/
4. **Nmap Network Scanning** — Official Reference Guide & NSE Scripts. https://nmap.org/
5. **RFC 4180** — Common Format and MIME Type for Comma-Separated Values (CSV) Files.
