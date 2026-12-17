#!/usr/bin/env python3
"""
================================================================================
AegisCampus IDS — DNS Exfiltration & Tunneling Detection Engine
Based on IEEE/IFIP IM 2019 Research:
"Real-Time Detection of DNS Exfiltration and Tunneling from Enterprise Networks"
Authors: Jawad Ahmed, Hassan Habibi Gharakheili, Qasim Raza, Craig Russell, Vijay Sivaraman
(University of New South Wales & CSIRO Data61, Sydney, Australia)
================================================================================
Implements:
- Stateless extraction of the 8 paper-specified FQDN attributes (<60 µs execution)
- Shannon Entropy H(X) calculation for measuring ciphertext/encoding uncertainty
- Pre-filtering whitelist of trusted enterprise & security domains (Table II)
- Anomaly scoring model calibrated with the paper's 0.54 threshold
================================================================================
"""

import math
import re
from typing import Dict, Tuple, List, Optional
from collections import Counter

# ─────────────────────────────────────────────────────────────────────────────
# Trusted Domain Whitelist (Paper Table II: Pre-filtered to achieve <2% false alarm)
# ─────────────────────────────────────────────────────────────────────────────
TRUSTED_DOMAINS = {
    "akadns.net",
    "googleapis.com",
    "gstatic.com",
    "in-addr.arpa",
    "ip6.arpa",
    "mcafee.com",
    "onmicrosoft.com",
    "senderbase.org",
    "sophosxl.net",
    "spamhaus.org",
    "spotify.com",
    "google.com",
    "apple.com",
    "microsoft.com",
    "windowsupdate.com",
    "amazonaws.com",
    "cloudflare.com",
    "akamaiedge.net",
    "azure.com",
    "office.com",
    "github.com",
}

# ─────────────────────────────────────────────────────────────────────────────
# 8-Attribute Stateless Extractor
# ─────────────────────────────────────────────────────────────────────────────
def calculate_shannon_entropy(s: str) -> float:
    """
    Calculate Shannon entropy of a string: H(X) = - sum(p(x) * log2(p(x)))
    Measures randomness and degree of non-readability/encryption.
    Normal domain labels typically range 1.5 - 2.8; exfiltration queries range 3.23 - 4.58.
    """
    if not s:
        return 0.0
    length = len(s)
    counts = Counter(s)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_primary_and_subdomain(fqdn: str) -> Tuple[str, str]:
    """
    Split FQDN into primary domain (SLD.TLD) and sub-domain portion.
    Exfiltration and C2 commands are carried inside the sub-domain portion.
    Example: 'YWJjZGVmZ2hpams.data.attacker.com' -> primary='attacker.com', sub='YWJjZGVmZ2hpams.data'
    """
    clean = fqdn.strip().rstrip(".").lower()
    labels = clean.split(".")
    if len(labels) <= 2:
        return clean, ""
    primary = ".".join(labels[-2:])
    subdomain = ".".join(labels[:-2])
    return primary, subdomain


def extract_dns_attributes(fqdn: str) -> Dict[str, float]:
    """
    Extracts the 8 stateless attributes defined in Section III-A of the research paper:
    1. Total count of characters in FQDN
    2. Count of characters in sub-domain
    3. Count of uppercase characters in query name
    4. Count of numerical characters in query name
    5. Shannon Entropy of string
    6. Number of discrete dot-separated labels
    7. Maximum label length in FQDN
    8. Average label length in FQDN
    """
    raw_fqdn = fqdn.strip().rstrip(".")
    labels = raw_fqdn.split(".") if raw_fqdn else []

    primary_domain, subdomain = extract_primary_and_subdomain(raw_fqdn)

    fqdn_chars_count = len(raw_fqdn)
    subdomain_chars_count = len(subdomain)
    uppercase_count = sum(1 for c in fqdn if c.isupper())
    numerical_count = sum(1 for c in raw_fqdn if c.isdigit())
    entropy = calculate_shannon_entropy(raw_fqdn)
    num_labels = len(labels)
    label_lens = [len(l) for l in labels] if labels else [0]
    label_max_chars = max(label_lens) if label_lens else 0
    label_avg_chars = round(sum(label_lens) / max(1, len(label_lens)), 2)

    return {
        "fqdn_chars_count": fqdn_chars_count,
        "subdomain_chars_count": subdomain_chars_count,
        "uppercase_chars_count": uppercase_count,
        "numerical_chars_count": numerical_count,
        "entropy": entropy,
        "num_labels": num_labels,
        "label_max_chars": label_max_chars,
        "label_avg_chars": label_avg_chars,
        "primary_domain": primary_domain,
        "subdomain": subdomain,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Anomaly Scorer & Classifier (Paper Calibrated Threshold: 0.54)
# ─────────────────────────────────────────────────────────────────────────────
def is_whitelisted_domain(primary_domain: str, extra_whitelist: Optional[List[str]] = None) -> bool:
    """Check if domain is in trusted enterprise whitelist (Section IV, Table II)."""
    p = primary_domain.lower()
    if p in TRUSTED_DOMAINS:
        return True
    for trusted in TRUSTED_DOMAINS:
        if p.endswith("." + trusted):
            return True
    if extra_whitelist:
        for w in extra_whitelist:
            w_clean = w.lower().strip()
            if p == w_clean or p.endswith("." + w_clean):
                return True
    return False


def evaluate_dns_query(
    fqdn: str,
    threshold: float = 0.54,
    extra_whitelist: Optional[List[str]] = None
) -> Tuple[bool, float, Dict]:
    """
    Evaluates a DNS query name for exfiltration & tunneling behavior.
    Returns: (is_anomalous: bool, anomaly_score: float, attributes: dict)

    Detection logic based on UNSW/CSIRO iForest parameter bounds (Fig. 2):
    - Detected instances: FQDN 33-218 chars, Subdomain 20-205 chars, Entropy 3.23-4.58,
      Dots count 4-26, Label Max 7-63 chars, Label Avg 7-52 chars.
    - Decision threshold: Anomaly score >= 0.54 (paper Table I & Section III-C).
    """
    attrs = extract_dns_attributes(fqdn)
    primary = attrs["primary_domain"]

    # Step 1: Whitelist bypass (Section IV Table II)
    if is_whitelisted_domain(primary, extra_whitelist):
        return False, 0.15, attrs

    # Step 2: Calculate composite anomaly score across the 8 attributes
    score_components = []

    # 1. Total FQDN Length (Weight: 0.18) - Paper normal avg ~20-38 chars, exfil 33-218 chars
    fqdn_len = attrs["fqdn_chars_count"]
    if fqdn_len >= 120:
        score_components.append(1.0 * 0.18)
    elif fqdn_len >= 55:
        score_components.append(((fqdn_len - 55) / 65) * 0.18)
    else:
        score_components.append(0.0)

    # 2. Subdomain Length (Weight: 0.22) - Payload is packed into subdomain
    sub_len = attrs["subdomain_chars_count"]
    if sub_len >= 90:
        score_components.append(1.0 * 0.22)
    elif sub_len >= 30:
        score_components.append(((sub_len - 30) / 60) * 0.22)
    else:
        score_components.append(0.0)

    # 3. Shannon Entropy (Weight: 0.24) - Paper: exfil typically 3.23 - 4.58
    entropy = attrs["entropy"]
    if entropy >= 4.0:
        score_components.append(1.0 * 0.24)
    elif entropy >= 3.2:
        score_components.append(((entropy - 3.2) / 0.8) * 0.24)
    else:
        score_components.append(0.0)

    # 4. Maximum Label Length (Weight: 0.16) - DET & exfil tools push 30 - 63 chars
    max_label = attrs["label_max_chars"]
    if max_label >= 50:
        score_components.append(1.0 * 0.16)
    elif max_label >= 28:
        score_components.append(((max_label - 28) / 22) * 0.16)
    else:
        score_components.append(0.0)

    # 5. Average Label Length (Weight: 0.10) - Exfil average 7 - 52
    avg_label = attrs["label_avg_chars"]
    if avg_label >= 25:
        score_components.append(1.0 * 0.10)
    elif avg_label >= 15:
        score_components.append(((avg_label - 15) / 10) * 0.10)
    else:
        score_components.append(0.0)

    # 6. High Number of Labels / Dots Count (Weight: 0.05) - e.g. 4+ labels
    num_labels = attrs["num_labels"]
    if num_labels >= 5:
        score_components.append(1.0 * 0.05)
    elif num_labels >= 4:
        score_components.append(0.5 * 0.05)
    else:
        score_components.append(0.0)

    # 7. Base64 / Hex Encoding Character Frequency (Weight: 0.05)
    num_digits = attrs["numerical_chars_count"]
    num_upper = attrs["uppercase_chars_count"]
    if (num_digits + num_upper) >= 12:
        score_components.append(1.0 * 0.05)
    elif (num_digits + num_upper) >= 5:
        score_components.append(0.5 * 0.05)
    else:
        score_components.append(0.0)

    anomaly_score = round(sum(score_components), 4)

    # Threshold comparison
    is_anomalous = anomaly_score >= threshold
    return is_anomalous, anomaly_score, attrs

