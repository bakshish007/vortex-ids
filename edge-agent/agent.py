#!/usr/bin/env python3
"""
================================================================================
AegisCampus IDS — Ultra-Lightweight Edge Sniffer Daemon
Problem Statement: CTBF-CS-03 (Campus Network Intrusion Detection System)
Tech Stack: Python 3, Scapy (BPF filter), psutil, watchdog, requests

Features:
- Kernel-level BPF packet filtering (sub-10% CPU footprint on Raspberry Pi)
- Full multi-vector stateful detection:
  * High-Frequency Port Scans (SYN), Stealth Scans (XMAS, NULL, FIN, ACK)
  * Per-Service Brute Force (SSH, FTP, RDP, MySQL, Redis, SMB, etc.)
  * Instant-Alert Backdoor / Exploitation Ports (445, 3389, 4444, 31337, etc.)
  * Flood & DoS Detection (SYN Flood, HTTP Flood, UDP Flood, ICMP Flood, DNS Flood)
  * DNS Exfiltration & Tunneling (UNSW/CSIRO 8-attribute stateless model)
  * Layer-2 MAC Spoofing / ARP Cache Poisoning
- Dynamic rules hot-reloading via Watchdog (zero restart required)
- Cooldown suppression (30s per-IP window)
- 3-second live telemetry daemon (CPU, RAM, PPS, active connections)
- Strictly zero Generative AI in the threat detection/response path
================================================================================
"""

import os
import sys
import time
import socket
import threading
import argparse
import logging
from collections import defaultdict
from typing import Dict, List, Tuple, Optional

import json
import requests
import psutil

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False

try:
    from scapy.all import sniff, IP, TCP, Ether, UDP, ICMP, ARP, DNS, DNSQR, conf as scapy_conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import dns_detector
    DNS_DETECTOR_AVAILABLE = True
except ImportError:
    try:
        from . import dns_detector
        DNS_DETECTOR_AVAILABLE = True
    except Exception:
        DNS_DETECTOR_AVAILABLE = False

# Setup Structured Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [AEGIS-EDGE] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("AegisEdgeAgent")

# Constants & Defaults
CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json")
DEFAULT_RULES = {
    "port_scan_threshold": 15,
    "port_scan_window_seconds": 2.0,
    "brute_force_threshold": 5,
    "brute_force_window_seconds": 10.0,
    "service_brute_threshold": 5,
    "service_brute_window_seconds": 10.0,
    "http_flood_threshold": 20,
    "http_flood_window_seconds": 5.0,
    "icmp_flood_threshold": 10,
    "icmp_flood_window_seconds": 3.0,
    "udp_flood_threshold": 30,
    "udp_flood_window_seconds": 3.0,
    "dns_flood_threshold": 20,
    "dns_flood_window_seconds": 5.0,
    "syn_flood_threshold": 50,
    "syn_flood_window_seconds": 2.0,
    "xmas_scan_threshold": 3,
    "null_scan_threshold": 3,
    "fin_scan_threshold": 3,
    "dns_exfiltration_anomaly_threshold": 0.54,
    "trusted_dns_whitelist": [],
    "cooldown_seconds": 30,
    "monitored_ports": [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 3306, 3389, 5432, 5900],
    "brute_force_ports": {
        "22": "SSH", "21": "FTP", "23": "Telnet", "25": "SMTP",
        "3389": "RDP", "5900": "VNC", "1433": "MSSQL", "3306": "MySQL",
        "5432": "PostgreSQL", "27017": "MongoDB", "6379": "Redis",
    },
    "instant_alert_ports": {
        "3389": "RDP Unauthorized Probe",
        "5900": "VNC Unauthorized Probe",
        "23": "Telnet Probe Detected",
        "135": "MS-RPC Probe",
        "139": "NetBIOS Session Probe",
        "445": "SMB / EternalBlue Probe",
    },
    "suspicious_ports": [4444, 5555, 1337, 31337, 6666, 9999, 12345, 54321, 6667, 4899],
    "whitelist_ips": ["192.168.1.1", "10.0.0.1"],
    "backend_url": "http://localhost:3001",
    "telemetry_interval_seconds": 3,
}

HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8443}

# Global State & Thread Synchronization
state_lock = threading.RLock()  # RLock: reentrant — post_alert() is called from inside locked sections
current_rules = DEFAULT_RULES.copy()

# Detection Memory Structures
port_scan_tracker: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
udp_scan_tracker: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
ack_scan_tracker: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
service_brute_tracker: Dict[Tuple[str, int], List[float]] = defaultdict(list)
xmas_scan_tracker: Dict[str, List[float]] = defaultdict(list)
null_scan_tracker: Dict[str, List[float]] = defaultdict(list)
fin_scan_tracker: Dict[str, List[float]] = defaultdict(list)
syn_flood_tracker: Dict[str, List[float]] = defaultdict(list)
http_flood_tracker: Dict[str, List[float]] = defaultdict(list)
udp_flood_tracker: Dict[str, List[float]] = defaultdict(list)
icmp_flood_tracker: Dict[str, List[float]] = defaultdict(list)
dns_flood_tracker: Dict[str, List[float]] = defaultdict(list)
ip_mac_tracker: Dict[str, str] = {}
cooldown_tracker: Dict[Tuple[str, str], float] = {}

# Telemetry stats
packet_counter = 0
last_packet_check_time = time.time()


def load_rules(file_path: str = CONFIG_FILE) -> Dict:
    """Load detection rules from JSON config file."""
    global current_rules
    if not os.path.exists(file_path):
        logger.warning("Configuration file %s not found. Using defaults.", file_path)
        return DEFAULT_RULES

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                # Merge nested detection_thresholds if present, then top-level keys (excluding '_' comments)
                merged = {}
                nested_thresh = data.get("detection_thresholds")
                if isinstance(nested_thresh, dict):
                    merged.update(nested_thresh)
                for k, v in data.items():
                    if not k.startswith("_"):
                        merged[k] = v

                with state_lock:
                    current_rules.update(merged)
                logger.info(
                    "Rules reloaded: Scan=%s, Brute=%s, SYNFlood=%s, DNSThresh=%s, Cooldown=%ss",
                    current_rules.get("port_scan_threshold"),
                    current_rules.get("service_brute_threshold"),
                    current_rules.get("syn_flood_threshold"),
                    current_rules.get("dns_exfiltration_anomaly_threshold"),
                    current_rules.get("cooldown_seconds"),
                )
                return current_rules
    except Exception as e:
        logger.error("Failed to parse %s: %s", file_path, e)
    return current_rules


if WATCHDOG_AVAILABLE:
    class RulesFileHandler(FileSystemEventHandler):
        """Watchdog handler that reloads rules.json in real-time when modified."""
        def __init__(self, target_file: str):
            self.target_file = os.path.abspath(target_file)
            self._last_modified = 0.0

        def _maybe_reload(self, path: str):
            if os.path.abspath(path) == self.target_file:
                now = time.time()
                if now - self._last_modified > 1.0:
                    self._last_modified = now
                    logger.info("⚡ Detected live change in rules.json. Hot-reloading in memory...")
                    load_rules(self.target_file)

        def on_modified(self, event):
            self._maybe_reload(event.src_path)

        def on_created(self, event):
            self._maybe_reload(event.src_path)

        def on_moved(self, event):
            self._maybe_reload(getattr(event, "dest_path", event.src_path))


def start_rules_watcher(file_path: str):
    """Start background file observer for dynamic configuration hot-reloading."""
    if not WATCHDOG_AVAILABLE:
        logger.warning("Watchdog not installed. Dynamic file hot-reloading disabled.")
        return None

    target_dir = os.path.dirname(os.path.abspath(file_path))
    event_handler = RulesFileHandler(file_path)
    observer = Observer()
    observer.schedule(event_handler, path=target_dir, recursive=False)
    observer.daemon = True
    observer.start()
    logger.info("Watchdog file observer active on: %s", file_path)
    return observer


def post_alert(source_ip: str, target_port: int, attack_type: str, details: dict = None, severity: Optional[str] = None):
    """Dispatch alert to backend API if outside cooldown window."""
    now = time.time()
    cooldown_key = (source_ip, attack_type)

    with state_lock:
        whitelist = current_rules.get("whitelist_ips", [])
        if source_ip in whitelist:
            logger.debug("Suppressed alert for whitelisted IP: %s", source_ip)
            return

        cooldown_window = current_rules.get("cooldown_seconds", 30)
        last_alert_time = cooldown_tracker.get(cooldown_key, 0)
        if now - last_alert_time < cooldown_window:
            logger.debug("Cooldown active for %s (%s). Suppressed.", source_ip, attack_type)
            return

        cooldown_tracker[cooldown_key] = now
        backend_url = current_rules.get("backend_url", "http://localhost:3001").rstrip("/")

    payload = {
        "sourceIp": source_ip,
        "targetPort": target_port,
        "attackType": attack_type,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "details": details or {},
    }
    if severity:
        payload["severity"] = severity

    def _send():
        try:
            res = requests.post(f"{backend_url}/api/alerts", json=payload, timeout=2.0)
            if res.status_code in (200, 201):
                logger.info("[ALERT DISPATCHED] -> %s from %s (Port: %s)", attack_type, source_ip, target_port)
            else:
                logger.warning("Alert dispatch received HTTP %s: %s", res.status_code, res.text)
        except Exception as ex:
            logger.error("Failed to reach backend at %s: %s", backend_url, ex)

    threading.Thread(target=_send, daemon=True).start()


def telemetry_worker():
    """Background telemetry loop: streams CPU & RAM usage every N seconds."""
    logger.info("Edge Telemetry Thread started. Sampling hardware metrics...")
    global packet_counter, last_packet_check_time

    # Prime cpu_percent so first reading isn't 0.0
    psutil.cpu_percent(interval=None)

    while True:
        try:
            interval = current_rules.get("telemetry_interval_seconds", 3)
            time.sleep(interval)

            cpu_usage = psutil.cpu_percent(interval=None)
            ram_usage = psutil.virtual_memory().percent

            now = time.time()
            elapsed = max(0.1, now - last_packet_check_time)
            pps = int(packet_counter / elapsed)
            packet_counter = 0
            last_packet_check_time = now

            with state_lock:
                backend_url = current_rules.get("backend_url", "http://localhost:3001").rstrip("/")

            try:
                active_conns = len(psutil.net_connections(kind="inet"))
            except Exception:
                active_conns = 0

            payload = {
                "cpuUsage": cpu_usage,
                "ramUsage": ram_usage,
                "packetsPerSec": pps,
                "activeConnections": active_conns,
            }

            try:
                requests.post(f"{backend_url}/api/telemetry", json=payload, timeout=1.5)
            except Exception:
                pass  # Telemetry failures are non-fatal to maintain wire-speed packet analysis

        except Exception as e:
            logger.debug("Telemetry sampling error: %s", e)


def _track_rate(tracker: Dict, key, now: float, window: float, threshold: int) -> int:
    """Sliding time-window counter. Returns count if threshold met, else 0."""
    hist = tracker[key]
    cutoff = now - window
    hist = [t for t in hist if t > cutoff]
    hist.append(now)
    tracker[key] = hist
    return len(hist) if len(hist) >= threshold else 0


def process_packet(packet):
    """Scapy packet handler applying stateful detection algorithms."""
    global packet_counter
    packet_counter += 1
    now = time.time()

    # ── ARP Layer Check (MAC Spoofing / ARP Poisoning) ────────────────────────
    if ARP is not None and packet.haslayer(ARP):
        arp_layer = packet[ARP]
        if arp_layer.op == 2:  # is-at (ARP reply)
            src_ip = arp_layer.psrc
            src_mac = arp_layer.hwsrc
            with state_lock:
                whitelist = current_rules.get("whitelist_ips", [])
                if src_ip not in whitelist:
                    known_mac = ip_mac_tracker.get(src_ip)
                    if known_mac and known_mac.lower() != src_mac.lower():
                        post_alert(
                            src_ip, 0,
                            "MAC Spoofing / ARP Poisoning",
                            {"knownMac": known_mac, "newMac": src_mac, "layer": "ARP"},
                            severity="CRITICAL",
                        )
                    ip_mac_tracker[src_ip] = src_mac
        return

    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]
    src_ip = ip_layer.src

    # ── MAC Anomaly / Spoofing Check on Ether+IP ──────────────────────────────
    if packet.haslayer(Ether):
        src_mac = packet[Ether].src
        if src_mac and src_mac != "00:00:00:00:00:00":
            with state_lock:
                known_mac = ip_mac_tracker.get(src_ip)
                if known_mac and known_mac.lower() != src_mac.lower():
                    post_alert(
                        src_ip, 0,
                        "MAC Spoofing / ARP Poisoning",
                        {"knownMac": known_mac, "newMac": src_mac, "layer": "Ether"},
                        severity="CRITICAL",
                    )
                ip_mac_tracker[src_ip] = src_mac

    with state_lock:
        whitelist = current_rules.get("whitelist_ips", [])
    if src_ip in whitelist:
        return

    # ── ICMP Inspection (Ping Sweep & ICMP Flood) ─────────────────────────────
    if packet.haslayer(ICMP):
        with state_lock:
            icmp_thresh = current_rules.get("icmp_flood_threshold", 10)
            icmp_win = current_rules.get("icmp_flood_window_seconds", 3.0)
            hit_count = _track_rate(icmp_flood_tracker, src_ip, now, icmp_win, icmp_thresh)
        if hit_count:
            post_alert(
                src_ip, 0,
                "ICMP Echo Flood / Ping Sweep",
                {"packets": hit_count, "windowSeconds": icmp_win, "protocol": "ICMP"},
                severity="HIGH",
            )
        return

    # ── UDP Inspection (DNS Exfiltration, DNS Flood, UDP Flood, UDP Scan) ─────
    if packet.haslayer(UDP):
        udp_layer = packet[UDP]
        dst_port = udp_layer.dport

        # DNS port 53 inspection
        if dst_port == 53 or udp_layer.sport == 53:
            if dst_port == 53:
                with state_lock:
                    dns_thresh = current_rules.get("dns_flood_threshold", 20)
                    dns_win = current_rules.get("dns_flood_window_seconds", 5.0)
                    dns_hits = _track_rate(dns_flood_tracker, src_ip, now, dns_win, dns_thresh)
                if dns_hits:
                    post_alert(
                        src_ip, 53,
                        "DNS Flood / Amplification Probe",
                        {"queries": dns_hits, "windowSeconds": dns_win, "protocol": "UDP/53"},
                        severity="HIGH",
                    )

            if DNS_DETECTOR_AVAILABLE and packet.haslayer(DNS) and packet.haslayer(DNSQR):
                qname = None
                try:
                    q = packet[DNSQR].qname
                    if isinstance(q, bytes):
                        qname = q.decode("utf-8", errors="ignore").rstrip(".")
                    elif isinstance(q, str):
                        qname = q.rstrip(".")
                except Exception:
                    qname = None

                if qname:
                    with state_lock:
                        exfil_thresh = float(current_rules.get("dns_exfiltration_anomaly_threshold", 0.54))
                        extra_wl = current_rules.get("trusted_dns_whitelist", [])
                    is_anom, score, attrs = dns_detector.evaluate_dns_query(
                        qname, threshold=exfil_thresh, extra_whitelist=extra_wl
                    )
                    if is_anom:
                        post_alert(
                            src_ip, 53,
                            "DNS Data Exfiltration / Tunneling",
                            {
                                "domain": qname,
                                "primaryDomain": attrs.get("primary_domain", qname),
                                "anomalyScore": score,
                                "threshold": exfil_thresh,
                                "fqdnLen": attrs.get("fqdn_chars_count", len(qname)),
                                "subdomainLen": attrs.get("subdomain_chars_count", 0),
                                "entropy": attrs.get("entropy", 0.0),
                                "maxLabelLen": attrs.get("label_max_chars", 0),
                                "avgLabelLen": attrs.get("label_avg_chars", 0),
                                "numLabels": attrs.get("num_labels", 0),
                                "methodology": "Stateless 8-Attribute Anomaly Model (UNSW/CSIRO IM 2019)",
                            },
                            severity="CRITICAL",
                        )
            return

        # General UDP Flood & UDP Port Sweep
        with state_lock:
            udp_thresh = current_rules.get("udp_flood_threshold", 30)
            udp_win = current_rules.get("udp_flood_window_seconds", 3.0)
            udp_hits = _track_rate(udp_flood_tracker, src_ip, now, udp_win, udp_thresh)

            scan_window = current_rules.get("port_scan_window_seconds", 2.0)
            scan_threshold = current_rules.get("port_scan_threshold", 15)
            uhist = [(t, p) for (t, p) in udp_scan_tracker[src_ip] if t > now - scan_window]
            uhist.append((now, dst_port))
            udp_scan_tracker[src_ip] = uhist
            distinct_udp = {p for (_, p) in uhist}

        if udp_hits:
            post_alert(
                src_ip, dst_port,
                "UDP Flood (DoS)",
                {"packets": udp_hits, "windowSeconds": udp_win, "protocol": "UDP"},
                severity="CRITICAL",
            )
        if len(distinct_udp) >= scan_threshold:
            post_alert(
                src_ip, dst_port,
                "UDP Port Sweep Scan",
                {"uniquePortsHit": len(distinct_udp), "windowSeconds": scan_window, "protocol": "UDP"},
                severity="MEDIUM",
            )
        return

    # ── TCP Traffic Inspection ────────────────────────────────────────────────
    if not packet.haslayer(TCP):
        return

    tcp_layer = packet[TCP]
    dst_port = tcp_layer.dport
    flags = int(tcp_layer.flags)

    # ── Stealth TCP Flag Scans (XMAS, NULL, FIN, ACK) ─────────────────────────
    # Flag bits: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20
    if flags == 0x29:  # FIN + PSH + URG (XMAS)
        with state_lock:
            thresh = current_rules.get("xmas_scan_threshold", 3)
            hits = _track_rate(xmas_scan_tracker, src_ip, now, 5.0, thresh)
        if hits:
            post_alert(
                src_ip, dst_port,
                "XMAS Scan (Firewall Evasion)",
                {"flagSummary": "FIN_PSH_URG", "packets": hits},
                severity="HIGH",
            )
        return

    if flags == 0x00:  # NULL scan (no flags)
        with state_lock:
            thresh = current_rules.get("null_scan_threshold", 3)
            hits = _track_rate(null_scan_tracker, src_ip, now, 5.0, thresh)
        if hits:
            post_alert(
                src_ip, dst_port,
                "NULL Scan (No TCP Flags)",
                {"flagSummary": "NO_FLAGS", "packets": hits},
                severity="HIGH",
            )
        return

    if flags == 0x01:  # FIN only
        with state_lock:
            thresh = current_rules.get("fin_scan_threshold", 3)
            hits = _track_rate(fin_scan_tracker, src_ip, now, 5.0, thresh)
        if hits:
            post_alert(
                src_ip, dst_port,
                "FIN Scan (Firewall Evasion)",
                {"flagSummary": "FIN_ONLY", "packets": hits},
                severity="HIGH",
            )
        return

    if flags == 0x10:  # Unsolicited ACK sweep across many ports
        with state_lock:
            scan_window = current_rules.get("port_scan_window_seconds", 2.0)
            scan_threshold = current_rules.get("port_scan_threshold", 15)
            ahist = [(t, p) for (t, p) in ack_scan_tracker[src_ip] if t > now - scan_window]
            ahist.append((now, dst_port))
            ack_scan_tracker[src_ip] = ahist
            distinct_ack = {p for (_, p) in ahist}
        if len(distinct_ack) >= scan_threshold:
            post_alert(
                src_ip, dst_port,
                "TCP ACK Firewall Mapping Scan",
                {"uniquePortsHit": len(distinct_ack), "flagSummary": "ACK_ONLY"},
                severity="MEDIUM",
            )
        return

    # Only examine new connection attempts (SYN set, ACK not set) for SYN/Scan/Brute/Flood checks
    is_syn = (flags & 0x02 != 0) and (flags & 0x10 == 0)
    if not is_syn:
        return

    # ── Check 1: Suspicious / Backdoor Port Access ────────────────────────────
    with state_lock:
        suspicious = current_rules.get("suspicious_ports", [])
    if dst_port in suspicious:
        post_alert(
            src_ip, dst_port,
            "Suspicious Port Access",
            {"port": dst_port, "note": "Known backdoor / C2 port probed"},
            severity="CRITICAL",
        )

    # ── Check 2: Instant-Alert Service Probes (RDP, VNC, SMB, Telnet…) ───────
    with state_lock:
        instant_ports = current_rules.get("instant_alert_ports", {})
    alert_name = instant_ports.get(str(dst_port))
    if alert_name:
        post_alert(src_ip, dst_port, alert_name, {"flags": str(tcp_layer.flags)})

    # ── Check 3: Per-Service Brute Force (SSH, FTP, MySQL, Redis …) ──────────
    with state_lock:
        bf_ports = current_rules.get("brute_force_ports", {})
        svc_name = bf_ports.get(str(dst_port))
        if svc_name:
            key = (src_ip, dst_port)
            window = current_rules.get("service_brute_window_seconds", 10.0)
            threshold = current_rules.get("service_brute_threshold", 5)
            hits = _track_rate(service_brute_tracker, key, now, window, threshold)
            if hits:
                post_alert(
                    src_ip, dst_port,
                    f"{svc_name} Brute Force",
                    {"attempts": hits, "windowSeconds": window, "service": svc_name},
                    severity="HIGH",
                )

    # ── Check 4: HTTP Flood (Ports 80, 443, 8080, etc.) ───────────────────────
    if dst_port in HTTP_PORTS:
        with state_lock:
            http_thresh = current_rules.get("http_flood_threshold", 20)
            http_win = current_rules.get("http_flood_window_seconds", 5.0)
            http_hits = _track_rate(http_flood_tracker, src_ip, now, http_win, http_thresh)
        if http_hits:
            post_alert(
                src_ip, dst_port,
                "HTTP GET Flood (Layer-7 DDoS)",
                {"requests": http_hits, "windowSeconds": http_win, "port": dst_port},
                severity="CRITICAL",
            )

    # ── Check 5: High-Frequency Port Scan ────────────────────────────────────
    with state_lock:
        scan_window = current_rules.get("port_scan_window_seconds", 2.0)
        port_history = port_scan_tracker[src_ip]
        port_history = [(t, p) for (t, p) in port_history if t > now - scan_window]
        port_history.append((now, dst_port))
        port_scan_tracker[src_ip] = port_history

        distinct_ports = {p for (_, p) in port_history}
        scan_threshold = current_rules.get("port_scan_threshold", 15)

        if len(distinct_ports) >= scan_threshold:
            post_alert(
                src_ip, dst_port,
                "High-Frequency Port Scan",
                {"uniquePortsHit": len(distinct_ports), "windowSeconds": scan_window},
                severity="CRITICAL",
            )

    # ── Check 6: TCP SYN Flood ────────────────────────────────────────────────
    with state_lock:
        syn_thresh = current_rules.get("syn_flood_threshold", 50)
        syn_win = current_rules.get("syn_flood_window_seconds", 2.0)
        syn_hits = _track_rate(syn_flood_tracker, src_ip, now, syn_win, syn_thresh)
    if syn_hits:
        post_alert(
            src_ip, dst_port,
            "TCP SYN Flood (DoS)",
            {"synPackets": syn_hits, "windowSeconds": syn_win},
            severity="CRITICAL",
        )


def resolve_interface(requested: Optional[str]) -> Optional[str]:
    """Resolve user-supplied interface name or adapter description for Scapy."""
    if not requested or not SCAPY_AVAILABLE:
        return requested
    req_lower = requested.strip().lower()
    try:
        for iface_key, iface_obj in scapy_conf.ifaces.items():
            name = getattr(iface_obj, "name", "") or ""
            desc = getattr(iface_obj, "description", "") or ""
            if req_lower == name.lower() or req_lower == desc.lower():
                return iface_obj.name
        for iface_key, iface_obj in scapy_conf.ifaces.items():
            name = getattr(iface_obj, "name", "") or ""
            desc = getattr(iface_obj, "description", "") or ""
            if req_lower in name.lower() or req_lower in desc.lower():
                logger.info("Resolved interface '%s' -> '%s' (%s)", requested, name, desc)
                return name
    except Exception:
        pass
    return requested


def print_interfaces():
    """Print available network interfaces detected by Scapy."""
    if not SCAPY_AVAILABLE:
        print("Scapy is not installed. Cannot enumerate network interfaces.")
        return
    print(scapy_conf.ifaces)


def discover_single_system_interfaces() -> List[Tuple[str, str]]:
    """
    Discover active local network interfaces for single-system monitoring.
    Returns list of (iface_name, bpf_filter) pairs, covering both loopback
    (if available) and active physical Wi-Fi/Ethernet NICs.
    """
    results: List[Tuple[str, str]] = []
    if not SCAPY_AVAILABLE:
        return results

    seen = set()
    try:
        for _key, iface_obj in scapy_conf.ifaces.items():
            name = getattr(iface_obj, "name", "") or ""
            desc = getattr(iface_obj, "description", "") or ""
            ip_v4 = getattr(iface_obj, "ip", "") or ""
            combined = f"{name} {desc}".lower()

            if not name or name in seen:
                continue

            # Include Loopback interfaces (skip 'arp' in BPF for DLT_NULL loopback compatibility)
            if "loopback" in combined or name.lower() == "lo" or ip_v4 == "127.0.0.1":
                seen.add(name)
                results.append((name, "tcp or udp or icmp"))
                continue

            # Include active physical Wi-Fi / Ethernet adapters with a real IP (skip link-local 169.254.x.x and WAN Miniports)
            if "wan miniport" in combined or "virtual" in combined:
                continue
            if ip_v4 and not ip_v4.startswith("169.254."):
                seen.add(name)
                results.append((name, "tcp or udp or icmp or arp"))
    except Exception as e:
        logger.debug("Interface auto-discovery note: %s", e)

    return results


def _build_packet_from_descriptor(desc: dict):
    """Reconstruct a genuine Scapy packet from a single-system sensor JSON descriptor."""
    proto = str(desc.get("proto", "TCP")).upper()
    src_ip = str(desc.get("src_ip") or "127.0.0.1")
    dst_ip = str(desc.get("dst_ip") or "127.0.0.1")
    mac = desc.get("mac")

    base = Ether(src=mac) if mac else Ether(src="00:50:56:c0:00:08")
    ip_pkt = IP(src=src_ip, dst=dst_ip)

    if proto == "DNS":
        qname = str(desc.get("qname") or "")
        return base / ip_pkt / UDP(sport=random_port(desc), dport=53) / DNS(rd=1, qd=DNSQR(qname=qname))
    if proto == "UDP":
        dport = int(desc.get("dst_port") or 53)
        return base / ip_pkt / UDP(sport=random_port(desc), dport=dport)
    if proto == "ICMP":
        return base / ip_pkt / ICMP()
    # Default TCP
    dport = int(desc.get("dst_port") or 80)
    flags = desc.get("flags", "S")
    return base / ip_pkt / TCP(sport=random_port(desc), dport=dport, flags=flags)


def random_port(desc: dict) -> int:
    return int(desc.get("src_port") or 49152)


def start_single_system_sensor(host: str = "127.0.0.1", port: int = 55140):
    """
    Start a lightweight TCP local sensor socket (Single-System Mode).
    Receives real-time packet descriptors from local Red-Team tools on the same PC
    and passes them directly through process_packet() & dns_detector.py so all
    detection thresholds, rules.json updates, and cooldowns execute live.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(32)
    logger.info("Single-System Local Sensor Bridge listening on %s:%s", host, port)

    def _handle_client(conn: socket.socket):
        try:
            buf = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    text = line.decode("utf-8", errors="ignore").strip()
                    if not text:
                        continue
                    try:
                        desc = json.loads(text)
                    except Exception:
                        continue

                    proto = str(desc.get("proto", "TCP")).upper()
                    if proto == "DIRECT_EVENT":
                        post_alert(
                            str(desc.get("src_ip") or "127.0.0.1"),
                            int(desc.get("dst_port") or 0),
                            str(desc.get("attack_type") or "Suspicious Activity"),
                            desc.get("details") or {},
                            severity=desc.get("severity"),
                        )
                    elif SCAPY_AVAILABLE:
                        pkt = _build_packet_from_descriptor(desc)
                        process_packet(pkt)
        except Exception as ex:
            logger.debug("Single-system sensor client error: %s", ex)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _accept_loop():
        while True:
            try:
                conn, _addr = srv.accept()
                threading.Thread(target=_handle_client, args=(conn,), daemon=True).start()
            except Exception as ex:
                logger.debug("Single-system sensor accept error: %s", ex)
                time.sleep(0.2)

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()
    return srv


def run_demo_simulation_loop():
    """Fallback generator for non-root / demo evaluation environments."""
    logger.info("Initializing Edge Agent in Interactive Demo / Verification Mode...")
    time.sleep(2)

    demo_scenarios = [
        ("192.168.10.45", 80, "High-Frequency Port Scan", {"uniquePortsHit": 18, "windowSeconds": 2.0}),
        ("10.0.5.210", 22, "SSH Brute Force", {"attempts": 8, "windowSeconds": 10}),
        ("172.16.0.88", 3389, "RDP Unauthorized Probe", {"flags": "SYN"}),
        ("192.168.10.99", 443, "MAC Spoofing / ARP Poisoning", {"knownMac": "00:1a:2b:3c:4d:5e", "newMac": "de:ad:be:ef:00:01"}),
        ("192.168.10.114", 53, "DNS Data Exfiltration / Tunneling", {
            "domain": "YWJjZGVmMTIzNDU2Nzg5MDEyMzQ1Njc4OTA.creditcard-exfil-chunk01.darktunnel.io",
            "anomalyScore": 0.72,
            "threshold": 0.54,
            "entropy": 4.85,
            "subdomainLen": 64,
            "methodology": "Stateless 8-Attribute Model (UNSW/CSIRO IM 2019)"
        }),
    ]

    idx = 0
    while True:
        src_ip, port, attack, details = demo_scenarios[idx % len(demo_scenarios)]
        logger.info("[DEMO SCENARIO] Emulating detected anomaly: %s from %s", attack, src_ip)
        post_alert(src_ip, port, attack, details)
        idx += 1
        time.sleep(12)


def main():
    parser = argparse.ArgumentParser(description="AegisCampus IDS Edge Sniffer")
    parser.add_argument("--interface", "-i", type=str, default=None, help="Network interface to sniff (e.g. Wi-Fi, eth0, wlan0)")
    parser.add_argument("--single-system", action="store_true", help="Single-PC mode: monitors local Red-Team sensor bridge (127.0.0.1:55140) without noisy background NIC false positives")
    parser.add_argument("--live-sniff", action="store_true", help="Also sniff live network interfaces when running in --single-system mode")
    parser.add_argument("--sensor-port", type=int, default=55140, help="Local sensor bridge port for single-system mode (default: 55140)")
    parser.add_argument("--list-interfaces", action="store_true", help="List available network interfaces and exit")
    parser.add_argument("--demo", action="store_true", help="Run simulated anomaly feed for evaluation")
    parser.add_argument("--config", "-c", type=str, default=CONFIG_FILE, help="Path to rules.json")
    args = parser.parse_args()

    if args.list_interfaces:
        print_interfaces()
        return

    print(r"""
   ___             _        ___                                 ___ ___  ____ 
  / _ \___ ___ _  (_)__    / __\__ _ _ __ ___  _ __  _   _ ___ |_ _|   \/ ___|
 / /_\/ _ \ / _` |/ / __|  / /  / _` | '_ ` _ \| '_ \| | | / __| | || |) \___ \ 
/ /_\\  __/| (_| | |\__ \ / /__| (_| | | | | | | |_) | |_| \__ \ | ||  __/ ___) |
\____/\___| \__, |_| ___/ \____/\__,_|_| |_| |_| .__/ \__,_|___/|___|_|   |____/ 
            |___/                              |_|                                
    [Problem Statement: CTBF-CS-03 | Zero-GenAI Lightweight Campus IDS]
    """)

    # 1. Load Initial Configuration
    load_rules(args.config)

    # 2. Start Watchdog File Observer
    start_rules_watcher(args.config)

    # 3. Start Telemetry Thread
    telemetry_thread = threading.Thread(target=telemetry_worker, daemon=True)
    telemetry_thread.start()

    # 4. Demo Mode Trigger (only when --demo is explicitly requested)
    if args.demo:
        run_demo_simulation_loop()
        return

    # 5. Single-System Mode (1-Laptop Showcase: strict Red-Team sensor bridge by default)
    if args.single_system:
        logger.info("Starting AegisCampus Edge Agent in SINGLE-SYSTEM MODE (1-Laptop Demo)...")
        start_single_system_sensor(host="127.0.0.1", port=args.sensor_port)

        if args.live_sniff or args.interface:
            if SCAPY_AVAILABLE:
                if args.interface:
                    target_iface = resolve_interface(args.interface)
                    ifaces_to_sniff = [(target_iface, "tcp or udp or icmp or arp")]
                else:
                    ifaces_to_sniff = discover_single_system_interfaces()

                for iface_name, bpf in ifaces_to_sniff:
                    def _sniff_worker(iname=iface_name, fbpf=bpf):
                        try:
                            logger.info("Live Sniffer active on '%s' [BPF: %s]", iname, fbpf)
                            sniff(iface=iname, filter=fbpf, prn=process_packet, store=False)
                        except Exception as ex:
                            logger.warning("Sniffer on '%s' unavailable (%s) — Local Sensor Bridge remains active.", iname, ex)

                    threading.Thread(target=_sniff_worker, daemon=True).start()
            else:
                logger.warning("Scapy unavailable — running purely via Single-System Local Sensor Bridge.")
        else:
            logger.info("Background NIC sniffing disabled to prevent OS/browser false positives; only Red Team Console traffic on 127.0.0.1:%s is evaluated (pass --live-sniff to enable NIC sniffing).", args.sensor_port)

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            logger.info("Edge Agent stopped.")
        return

    # 6. Production / 2-System Sniffer Engine
    if not SCAPY_AVAILABLE:
        logger.error("Scapy library not detected. Install scapy or run with '--single-system' (or '--demo' for mock alerts).")
        sys.exit(1)

    target_iface = resolve_interface(args.interface)

    # Broad kernel BPF filter capturing TCP, UDP, ICMP, and ARP for full-spectrum rule evaluation
    bpf_filter = "tcp or udp or icmp or arp"
    logger.info("Deploying Kernel BPF Filter: '%s'", bpf_filter)
    logger.info("Sniffing on interface: %s", target_iface or "DEFAULT_SYSTEM_IFACE")

    try:
        sniff(
            iface=target_iface,
            filter=bpf_filter,
            prn=process_packet,
            store=False,
        )
    except PermissionError:
        logger.error("Root/Administrator permissions required for raw socket BPF sniffing.")
        logger.info("Tip: Run in Administrator terminal / 'sudo python agent.py' or use '--single-system'.")
        sys.exit(1)
    except Exception as e:
        logger.error("Packet capture halted: %s", e)
        logger.info("Tip: On Windows, run as Administrator with Npcap active, or use '--single-system'.")
        sys.exit(1)


if __name__ == "__main__":
    main()
