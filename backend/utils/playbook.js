/**
 * AegisCampus IDS — Deterministic Playbook Engine
 * Strictly avoids Generative AI to guarantee zero-latency, sub-millisecond,
 * and deterministic, auditable mitigation scripts for campus network operators.
 */

function sanitizeIp(ip) {
  if (!ip || typeof ip !== 'string') return '0.0.0.0';
  // Allow only valid IPv4 characters to prevent bash injection in mitigation script
  const clean = ip.replace(/[^0-9.]/g, '');
  return clean || '0.0.0.0';
}

const VALID_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);

function getPlaybook(attackType, sourceIp, targetPort = 0, requestedSeverity = null) {
  const cleanIp = sanitizeIp(sourceIp);
  const typeNormalized = (attackType || '').toLowerCase().trim();
  const portNum = Number(targetPort) || 0;
  const timestampIso = new Date().toISOString();
  const overrideSeverity =
    requestedSeverity && VALID_SEVERITIES.has(String(requestedSeverity).toUpperCase())
      ? String(requestedSeverity).toUpperCase()
      : null;

  // 0. DNS Exfiltration & Tunneling (UNSW/CSIRO Paper: Jawad Ahmed et al.)
  if (
    typeNormalized.includes('dns') &&
    (typeNormalized.includes('exfil') ||
      typeNormalized.includes('tunnel') ||
      typeNormalized.includes('covert'))
  ) {
    return {
      severity: overrideSeverity || 'CRITICAL',
      mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: Real-Time DNS Exfiltration / Tunneling Detected
# Target Offending Host: ${cleanIp}
# Port: ${portNum || 53} (DNS UDP/TCP)
# Timestamp: ${timestampIso}
# Methodology: Stateless 8-Attribute Anomaly Scoring (UNSW/CSIRO Model)
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Halting covert DNS exfiltration channel from ${cleanIp}..."

# Step 1: Immediately drop outbound and ingress DNS traffic from compromised host
iptables -A INPUT -p udp --dport 53 -s ${cleanIp} -j DROP
iptables -A INPUT -p tcp --dport 53 -s ${cleanIp} -j DROP
iptables -A FORWARD -p udp --dport 53 -s ${cleanIp} -j DROP

# Step 2: Terminate active UDP/TCP DNS sockets associated with this client
ss -K dst :53 src ${cleanIp} 2>/dev/null || true
conntrack -D -p udp --dport 53 -s ${cleanIp} 2>/dev/null || true

# Step 3: Log exfiltration attempt for digital forensics audit
iptables -A INPUT -p udp --dport 53 -s ${cleanIp} -m limit --limit 3/min -j LOG --log-prefix "AEGIS-DNS-EXFIL-BLOCKED: "

echo "[AEGIS-IDS] Host ${cleanIp} DNS exfiltration channel severed successfully."
exit 0
`,
    };
  }

  // 1. DoS / DDoS Floods & Amplification (SYN, UDP, ICMP, HTTP, Slowloris, DNS/NTP/Memcached)
  if (
    typeNormalized.includes('flood') ||
    typeNormalized.includes('dos') ||
    typeNormalized.includes('slowloris') ||
    typeNormalized.includes('amplif')
  ) {
    const isCritical =
      typeNormalized.includes('syn') ||
      typeNormalized.includes('udp') ||
      typeNormalized.includes('http') ||
      typeNormalized.includes('amplif');
    return {
      severity: overrideSeverity || (isCritical ? 'CRITICAL' : 'HIGH'),
      mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: ${attackType || 'Denial of Service / Flood'}
# Target Source IP: ${cleanIp}
# Target Port: ${portNum || 'ALL'}
# Timestamp: ${timestampIso}
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Mitigating flood / DoS traffic from ${cleanIp}..."

# Step 1: Enable kernel SYN cookies against half-open exhaustion
sysctl -w net.ipv4.tcp_syncookies=1 2>/dev/null || true

# Step 2: Drop high-volume flood packets from offending source
iptables -I INPUT 1 -s ${cleanIp} -j DROP
iptables -I FORWARD 1 -s ${cleanIp} -j DROP

# Step 3: Flush active tracked connections for source IP
conntrack -D -s ${cleanIp} 2>/dev/null || true

echo "[AEGIS-IDS] DoS traffic from ${cleanIp} dropped successfully."
exit 0
`,
    };
  }

  // 2. SMB / EternalBlue / Exploitation / Reverse Shell / C2 / Malware Probes
  if (
    typeNormalized.includes('eternalblue') ||
    typeNormalized.includes('smb') ||
    typeNormalized.includes('shellshock') ||
    typeNormalized.includes('log4shell') ||
    typeNormalized.includes('reverse shell') ||
    typeNormalized.includes('c2') ||
    typeNormalized.includes('beacon') ||
    typeNormalized.includes('suspicious port') ||
    typeNormalized.includes('metasploit') ||
    typeNormalized.includes('kerberoast') ||
    typeNormalized.includes('credential dump') ||
    typeNormalized.includes('lateral') ||
    portNum === 445 ||
    portNum === 4444 ||
    portNum === 31337 ||
    portNum === 54321
  ) {
    return {
      severity: overrideSeverity || 'CRITICAL',
      mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: ${attackType || 'Critical Exploitation / C2 Probe'}
# Target Source IP: ${cleanIp}
# Target Port: ${portNum || 'N/A'}
# Timestamp: ${timestampIso}
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Isolating exploitation / C2 host: ${cleanIp} (Port ${portNum || 'N/A'})"

# Step 1: Block both ingress and egress to prevent reverse shell / lateral spread
iptables -I INPUT 1 -s ${cleanIp} -j DROP
iptables -I OUTPUT 1 -d ${cleanIp} -j DROP
iptables -I FORWARD 1 -s ${cleanIp} -j DROP

# Step 2: Sever any live TCP sessions immediately
ss -K dst ${cleanIp} 2>/dev/null || true
ss -K src ${cleanIp} 2>/dev/null || true
conntrack -D -s ${cleanIp} 2>/dev/null || true

echo "[AEGIS-IDS] Host ${cleanIp} completely quarantined."
exit 0
`,
    };
  }

  // 3. Port Scans / Nmap Reconnaissance / OS Fingerprinting
  if (
    typeNormalized.includes('scan') ||
    typeNormalized.includes('port') ||
    typeNormalized.includes('fingerprint') ||
    typeNormalized.includes('ping sweep') ||
    typeNormalized.includes('version') ||
    typeNormalized.includes('vuln')
  ) {
    const defaultSev =
      typeNormalized.includes('connect') ||
      typeNormalized.includes('ack') ||
      typeNormalized.includes('udp') ||
      typeNormalized.includes('version') ||
      typeNormalized.includes('fast')
        ? 'MEDIUM'
        : typeNormalized.includes('ping')
        ? 'LOW'
        : 'CRITICAL';

    return {
      severity: overrideSeverity || defaultSev,
      mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: ${attackType || 'Port Scan / Reconnaissance Detected'}
# Target Source IP: ${cleanIp}
# Timestamp: ${timestampIso}
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Applying quarantine for scanning host: ${cleanIp}"

# Step 1: Drop all ingress and forwarded traffic from offending host
iptables -A INPUT -s ${cleanIp} -j DROP
iptables -A FORWARD -s ${cleanIp} -j DROP

# Step 2: Rate limit logging to prevent syslog flooding
iptables -A INPUT -s ${cleanIp} -m limit --limit 5/min -j LOG --log-prefix "AEGIS-QUARANTINE-SCAN: "

# Step 3: Terminate established connections from this IP
conntrack -D -s ${cleanIp} 2>/dev/null || true

echo "[AEGIS-IDS] Host ${cleanIp} quarantined successfully via iptables."
exit 0
`,
    };
  }

  // 4. Service Brute Force & Unauthorized Auth (SSH, FTP, MySQL, Redis, HTTP, Telnet, VNC)
  if (
    typeNormalized.includes('ssh') ||
    typeNormalized.includes('brute') ||
    typeNormalized.includes('spray') ||
    typeNormalized.includes('telnet') ||
    typeNormalized.includes('vnc') ||
    typeNormalized.includes('redis') ||
    typeNormalized.includes('mysql') ||
    typeNormalized.includes('mongo') ||
    typeNormalized.includes('ftp')
  ) {
    const svcPort = portNum || 22;
    return {
      severity: overrideSeverity || 'HIGH',
      mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: ${attackType || 'Service Brute Force Attack'}
# Target Source IP: ${cleanIp}
# Port: ${svcPort}
# Timestamp: ${timestampIso}
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Mitigating Brute Force / Unauth Probe from ${cleanIp} on Port ${svcPort}"

# Step 1: Immediately drop traffic to targeted service port from offending host
iptables -A INPUT -p tcp --dport ${svcPort} -s ${cleanIp} -j DROP

# Step 2: Add to dynamic recent hitlist for stateful suppression (1-hour block)
iptables -A INPUT -p tcp --dport ${svcPort} -m state --state NEW -m recent --update --seconds 3600 --hitcount 3 --name SVC_ATTACK -j DROP

# Step 3: Flush existing sockets from source IP
ss -K dst :${svcPort} src ${cleanIp} 2>/dev/null || true

echo "[AEGIS-IDS] Port ${svcPort} protection active for ${cleanIp}."
exit 0
`,
    };
  }

  // 5. RDP Probe
  if (typeNormalized.includes('rdp') || portNum === 3389) {
    return {
      severity: overrideSeverity || 'MEDIUM',
      mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: Unauthorized RDP Probe (Port 3389)
# Target Source IP: ${cleanIp}
# Timestamp: ${timestampIso}
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Blocking unauthorized RDP access from ${cleanIp}"

# Step 1: Reject RDP attempts cleanly to avoid hung socket allocations
iptables -A INPUT -p tcp --dport 3389 -s ${cleanIp} -j REJECT --reject-with tcp-reset

echo "[AEGIS-IDS] RDP Port 3389 blocked for ${cleanIp}."
exit 0
`,
    };
  }

  // 6. MAC Spoofing / ARP Poisoning / DNS Spoofing
  if (typeNormalized.includes('mac') || typeNormalized.includes('spoof') || typeNormalized.includes('arp')) {
    return {
      severity: overrideSeverity || 'CRITICAL',
      mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: MAC Spoofing / ARP Cache Poisoning Anomaly
# Target Source IP: ${cleanIp}
# Timestamp: ${timestampIso}
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Isolating anomalous MAC/ARP binding for ${cleanIp}"

# Step 1: Filter poisoned ARP ingress frames
arptables -A INPUT --source-ip ${cleanIp} -j DROP 2>/dev/null || true

# Step 2: Invalidate local kernel ARP cache entry for this IP
ip neigh replace ${cleanIp} nud failed dev eth0 2>/dev/null || arp -d ${cleanIp} 2>/dev/null || true

# Step 3: Block layer-3 routing for this IP
iptables -A INPUT -s ${cleanIp} -j DROP

echo "[AEGIS-IDS] ARP cache purged and IP ${cleanIp} dropped."
exit 0
`,
    };
  }

  // 7. Default Suspicious Threshold Violation
  return {
    severity: overrideSeverity || 'LOW',
    mitigationScript: `#!/bin/bash
# ==============================================================================
# AegisCampus IDS — Deterministic Mitigation Playbook
# Incident: ${attackType || 'Suspicious Network Anomaly'}
# Target Source IP: ${cleanIp}
# Timestamp: ${timestampIso}
# Engine: Rule-Based Deterministic (Zero GenAI)
# ==============================================================================

echo "[AEGIS-IDS] Enforcing rate limit on suspicious host: ${cleanIp}"

# Step 1: Enforce rate limit (10 packets/second burst)
iptables -A INPUT -s ${cleanIp} -m limit --limit 10/second --limit-burst 20 -j ACCEPT
iptables -A INPUT -s ${cleanIp} -j DROP

echo "[AEGIS-IDS] Rate limiting applied to ${cleanIp}."
exit 0
`,
  };
}

module.exports = {
  getPlaybook,
  sanitizeIp,
};
