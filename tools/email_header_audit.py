#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Email Header Security Audit Pro

Defensive tool that analyzes full email headers and generates TXT, JSON, and PDF reports.
It checks:
- SPF
- DKIM
- DMARC
- Received chain
- Domain alignment

Note: This tool reads what is present in the email header. It cannot reveal a sender's private
IP when the provider hides it, and it does not cryptographically re-verify DKIM signatures.
It evaluates Authentication-Results and visible header evidence.
"""

from __future__ import annotations

import argparse
import email
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import textwrap
import time
import urllib.request
from dataclasses import dataclass, asdict
from datetime import datetime
from email import policy
from email.parser import Parser
from typing import Any, Dict, List, Optional, Tuple

try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate,
        Paragraph,
        Spacer,
        Table,
        TableStyle,
        PageBreak,
    )
    REPORTLAB_AVAILABLE = True
except Exception:
    REPORTLAB_AVAILABLE = False


STATUS_ORDER = {"PASS": 0, "WARN": 1, "FAIL": 2, "UNKNOWN": 3, "INFO": 4}
AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z0-9_-]+)", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_DOMAIN_RE = re.compile(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
DOMAIN_RE = re.compile(r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")


@dataclass
class CheckResult:
    name: str
    status: str
    details: str
    recommendation: str


@dataclass
class IPInfo:
    ip: str
    type: str
    reverse_dns: str = "-"
    geo: str = "-"
    whois_owner: str = "-"


@dataclass
class ReceivedHop:
    index: int
    order: str
    header: str
    ips: List[str]
    domains: List[str]
    possible_private_ip: bool


def now_stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def safe_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).replace("\r", " ").strip()


def read_input(path: Optional[str], use_stdin: bool) -> str:
    if use_stdin:
        data = sys.stdin.read()
    else:
        if not path:
            raise SystemExit("Error: header file is required. Use --stdin to read from STDIN.")
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = f.read()
    if not data.strip():
        raise SystemExit("Error: input header is empty.")
    return data


def strip_body(raw: str) -> str:
    # Gmail Show Original sometimes includes body after the headers. Keep only header block.
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    return parts[0] if parts else raw


def unfold_headers(raw_header: str) -> List[str]:
    lines = raw_header.splitlines()
    result: List[str] = []
    current = ""
    for line in lines:
        if not line.strip():
            break
        if line.startswith((" ", "\t")):
            current += " " + line.strip()
        else:
            if current:
                result.append(current)
            current = line.rstrip()
    if current:
        result.append(current)
    return result


def parse_message(raw: str):
    # Parse header only to avoid accidental body parsing issues.
    header_only = strip_body(raw)
    return Parser(policy=policy.default).parsestr(header_only)


def get_all_header(msg, name: str) -> List[str]:
    return [safe_text(x) for x in msg.get_all(name, [])]


def get_first_header(msg, name: str) -> str:
    vals = get_all_header(msg, name)
    return vals[0] if vals else ""


def extract_email_domain(value: str) -> str:
    value = safe_text(value).lower()
    match = EMAIL_DOMAIN_RE.search(value)
    if match:
        return normalize_domain(match.group(1))
    # Return-Path can be <> or bounce format. Fallback to a bare domain if present.
    match = DOMAIN_RE.search(value)
    if match:
        return normalize_domain(match.group(1))
    return ""


def normalize_domain(domain: str) -> str:
    domain = safe_text(domain).lower()
    domain = domain.strip("<>[]()'\".,; ")
    if domain.startswith("@"):
        domain = domain[1:]
    return domain


def approx_relaxed_alignment(from_domain: str, other_domain: str) -> Tuple[bool, str]:
    """Approximate DMARC relaxed alignment.

    True DMARC relaxed alignment should use the organizational domain and public suffix list.
    To avoid external dependencies, this function uses a safe approximation:
    exact match OR one domain is a suffix of the other.
    """
    f = normalize_domain(from_domain)
    o = normalize_domain(other_domain)
    if not f or not o:
        return False, "missing domain"
    if f == o:
        return True, "exact alignment"
    if f.endswith("." + o) or o.endswith("." + f):
        return True, "relaxed alignment approximation"
    return False, "not aligned"


def extract_authentication_results(auth_headers: List[str]) -> Dict[str, Any]:
    combined = "\n".join(auth_headers)
    results: Dict[str, Any] = {
        "raw": auth_headers,
        "spf": "",
        "dkim": "",
        "dmarc": "",
        "smtp_mailfrom": "",
        "header_from": "",
        "dkim_header_i": [],
        "dkim_domains": [],
        "spf_client_ip": "",
    }

    for key, value in AUTH_RESULT_RE.findall(combined):
        key_l = key.lower()
        if not results.get(key_l):
            results[key_l] = value.lower()

    m = re.search(r"smtp\.mailfrom\s*=\s*([^;\s]+)", combined, re.I)
    if m:
        results["smtp_mailfrom"] = normalize_domain(m.group(1))

    m = re.search(r"header\.from\s*=\s*([^;\s]+)", combined, re.I)
    if m:
        results["header_from"] = normalize_domain(m.group(1))

    for m in re.finditer(r"header\.i\s*=\s*([^;\s]+)", combined, re.I):
        value = m.group(1).strip()
        results["dkim_header_i"].append(value)
        d = extract_email_domain(value) or normalize_domain(value)
        if d and d not in results["dkim_domains"]:
            results["dkim_domains"].append(d)

    m = re.search(r"client-ip\s*=\s*([0-9.]+)", combined, re.I)
    if m:
        results["spf_client_ip"] = m.group(1)

    return results


def parse_received_spf(headers: List[str]) -> Dict[str, str]:
    combined = "\n".join(headers)
    out = {"raw": combined, "result": "", "client_ip": "", "envelope_from": ""}
    if not combined:
        return out
    m = re.search(r"^\s*([a-zA-Z0-9_-]+)\b", combined)
    if m:
        out["result"] = m.group(1).lower()
    m = re.search(r"client-ip\s*=\s*([0-9.]+)", combined, re.I)
    if m:
        out["client_ip"] = m.group(1)
    m = re.search(r"envelope-from\s*=\s*([^;\s]+)", combined, re.I)
    if m:
        out["envelope_from"] = m.group(1).strip("<>")
    return out


def parse_dkim_signatures(headers: List[str]) -> List[Dict[str, str]]:
    sigs: List[Dict[str, str]] = []
    for h in headers:
        item = {"raw": h, "domain": "", "selector": "", "algorithm": ""}
        m = re.search(r"\bd\s*=\s*([^;\s]+)", h, re.I)
        if m:
            item["domain"] = normalize_domain(m.group(1))
        m = re.search(r"\bs\s*=\s*([^;\s]+)", h, re.I)
        if m:
            item["selector"] = m.group(1).strip()
        m = re.search(r"\ba\s*=\s*([^;\s]+)", h, re.I)
        if m:
            item["algorithm"] = m.group(1).strip()
        sigs.append(item)
    return sigs


def is_valid_ipv4(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def ip_type(ip: str) -> str:
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return "Invalid"
    if obj.is_private:
        return "Private"
    if obj.is_loopback:
        return "Loopback"
    if obj.is_link_local:
        return "Link-local"
    if obj.is_multicast:
        return "Multicast"
    if obj.is_reserved:
        return "Reserved"
    if obj.is_global:
        return "Public"
    return "Special"


def reverse_dns(ip: str, enabled: bool) -> str:
    if not enabled:
        return "-"
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "-"


def geo_lookup(ip: str, enabled: bool, timeout: int = 5) -> str:
    if not enabled or ip_type(ip) != "Public":
        return "-"
    url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if data.get("status") != "success":
            return "not available"
        parts = [
            data.get("city") or "",
            data.get("regionName") or "",
            data.get("country") or "",
        ]
        loc = ", ".join([p for p in parts if p]) or "unknown location"
        isp = data.get("isp") or "unknown ISP"
        org = data.get("org") or "unknown org"
        asn = data.get("as") or "unknown AS"
        return f"{loc} | ISP: {isp} | Org: {org} | {asn}"
    except Exception:
        return "lookup failed"


def whois_owner(ip: str, enabled: bool) -> str:
    if not enabled or ip_type(ip) != "Public":
        return "-"
    try:
        proc = subprocess.run(
            ["whois", ip], capture_output=True, text=True, timeout=8, check=False
        )
        text = proc.stdout + "\n" + proc.stderr
        for key in ["OrgName", "org-name", "netname", "owner", "Organization", "CustName", "descr"]:
            m = re.search(rf"^{re.escape(key)}\s*:\s*(.+)$", text, re.I | re.M)
            if m:
                return m.group(1).strip()[:120]
        return "not found"
    except FileNotFoundError:
        return "whois missing"
    except Exception:
        return "lookup failed"


def extract_domains_from_text(text: str) -> List[str]:
    domains = []
    for m in DOMAIN_RE.finditer(text):
        d = normalize_domain(m.group(1))
        # Skip obvious invalid domains from timestamps or IDs where possible.
        if d and not re.match(r"^\d+\.\d+$", d) and d not in domains:
            domains.append(d)
    return domains[:10]


def build_received_hops(received_headers: List[str]) -> List[ReceivedHop]:
    hops: List[ReceivedHop] = []
    total = len(received_headers)
    for i, header in enumerate(received_headers, start=1):
        ips = [ip for ip in IPV4_RE.findall(header) if is_valid_ipv4(ip)]
        domains = extract_domains_from_text(header)
        private_present = any(ip_type(ip) != "Public" for ip in ips)
        order = "newest" if i == 1 else ("oldest" if i == total else "middle")
        hops.append(ReceivedHop(i, order, header, ips, domains, private_present))
    return hops


def all_ips_from_headers(lines: List[str]) -> List[str]:
    found = []
    for line in lines:
        for ip in IPV4_RE.findall(line):
            if is_valid_ipv4(ip) and ip not in found:
                found.append(ip)
    return found


def determine_origin_ip(hops: List[ReceivedHop], all_public_ips: List[str]) -> Tuple[str, str]:
    # Oldest Received header is usually the last one. Use its first public IP if present.
    for hop in reversed(hops):
        for ip in hop.ips:
            if ip_type(ip) == "Public":
                return ip, hop.header
    if all_public_ips:
        return all_public_ips[-1], "Fallback: last public IP found in header."
    return "", ""


def status_from_auth_result(result: str) -> str:
    r = (result or "").lower()
    if r in {"pass", "bestguesspass"}:
        return "PASS"
    if r in {"fail", "policy", "reject"}:
        return "FAIL"
    if r in {"softfail", "neutral", "temperror", "permerror"}:
        return "WARN"
    return "UNKNOWN"


def analyze_checks(
    from_domain: str,
    return_path_domain: str,
    auth: Dict[str, Any],
    received_spf: Dict[str, str],
    dkim_sigs: List[Dict[str, str]],
    received_hops: List[ReceivedHop],
) -> Tuple[List[CheckResult], Dict[str, Any]]:
    checks: List[CheckResult] = []
    smtp_mailfrom_domain = extract_email_domain(auth.get("smtp_mailfrom", "")) or normalize_domain(auth.get("smtp_mailfrom", ""))
    if not smtp_mailfrom_domain and received_spf.get("envelope_from"):
        smtp_mailfrom_domain = extract_email_domain(received_spf["envelope_from"])
    if not smtp_mailfrom_domain:
        smtp_mailfrom_domain = return_path_domain

    spf_result = auth.get("spf") or received_spf.get("result")
    spf_status = status_from_auth_result(spf_result)
    spf_aligned, spf_align_note = approx_relaxed_alignment(from_domain, smtp_mailfrom_domain)
    spf_aligned_pass = spf_status == "PASS" and spf_aligned

    if spf_status == "PASS":
        details = f"SPF result is pass. Envelope/smtp.mailfrom domain: {smtp_mailfrom_domain or 'not found'}. Alignment: {spf_align_note}."
        recommendation = "Good. Keep SPF record strict and include only authorized senders."
    elif spf_status == "FAIL":
        details = f"SPF result is fail. Envelope/smtp.mailfrom domain: {smtp_mailfrom_domain or 'not found'}."
        recommendation = "Investigate sender authorization. This can indicate spoofing or bad DNS SPF configuration."
    elif spf_status == "WARN":
        details = f"SPF result is {spf_result}. Envelope/smtp.mailfrom domain: {smtp_mailfrom_domain or 'not found'}."
        recommendation = "Review SPF DNS record and sending infrastructure."
    else:
        details = "No clear SPF result found in Authentication-Results or Received-SPF."
        recommendation = "Check full headers from the final receiving mail server."
    checks.append(CheckResult("SPF", spf_status, details, recommendation))

    # DKIM domains from auth header.i and DKIM-Signature d= values.
    dkim_domains: List[str] = []
    for d in auth.get("dkim_domains", []):
        d = normalize_domain(d)
        if d and d not in dkim_domains:
            dkim_domains.append(d)
    for sig in dkim_sigs:
        d = normalize_domain(sig.get("domain", ""))
        if d and d not in dkim_domains:
            dkim_domains.append(d)

    dkim_result = auth.get("dkim", "")
    dkim_status = status_from_auth_result(dkim_result)
    dkim_alignment_notes = []
    dkim_any_aligned = False
    for d in dkim_domains:
        aligned, note = approx_relaxed_alignment(from_domain, d)
        dkim_alignment_notes.append(f"{d}: {note}")
        if aligned:
            dkim_any_aligned = True
    dkim_aligned_pass = dkim_status == "PASS" and dkim_any_aligned

    if dkim_status == "PASS":
        details = f"DKIM result is pass. DKIM domains: {', '.join(dkim_domains) or 'not found'}. Alignment: {'; '.join(dkim_alignment_notes) or 'not found'}."
        recommendation = "Good. Confirm DKIM selector rotation and keep private keys secure."
    elif dkim_status == "FAIL":
        details = f"DKIM result is fail. DKIM domains: {', '.join(dkim_domains) or 'not found'}."
        recommendation = "Treat carefully. The message may have been modified or signed by an untrusted domain."
    elif dkim_status == "WARN":
        details = f"DKIM result is {dkim_result}. DKIM domains: {', '.join(dkim_domains) or 'not found'}."
        recommendation = "Review DKIM DNS selector and mail signing configuration."
    else:
        details = f"No clear DKIM result found. DKIM-Signature headers found: {len(dkim_sigs)}."
        recommendation = "Check Authentication-Results from the destination provider."
    checks.append(CheckResult("DKIM", dkim_status, details, recommendation))

    dmarc_result = auth.get("dmarc", "")
    dmarc_status = status_from_auth_result(dmarc_result)
    computed_dmarc_alignment = spf_aligned_pass or dkim_aligned_pass

    if dmarc_status == "PASS":
        details = "DMARC result is pass. At least one authenticated identifier aligns with the From domain."
        recommendation = "Good. A stronger DMARC policy such as quarantine or reject can reduce spoofing."
    elif dmarc_status == "FAIL":
        details = "DMARC result is fail. SPF/DKIM did not pass with aligned domains, or policy rejected alignment."
        recommendation = "Be careful with this email. Verify sender through another channel."
    elif dmarc_status == "WARN":
        details = f"DMARC result is {dmarc_result}."
        recommendation = "Review DMARC DNS policy and alignment details."
    else:
        details = f"No clear DMARC result found. Approximate computed alignment: {'yes' if computed_dmarc_alignment else 'no'}"
        recommendation = "Check whether the sending domain has a DMARC record and whether receiver evaluated it."
    checks.append(CheckResult("DMARC", dmarc_status, details, recommendation))

    if not received_hops:
        rc_status = "UNKNOWN"
        rc_details = "No Received headers found. Origin path cannot be reconstructed."
        rc_rec = "Use full original headers, not a forwarded copy or screenshot."
    elif len(received_hops) == 1:
        rc_status = "WARN"
        rc_details = "Only one Received header found. This gives limited path visibility."
        rc_rec = "Compare with server logs or request full original message headers."
    else:
        rc_status = "PASS"
        private_count = sum(1 for h in received_hops if h.possible_private_ip)
        rc_details = f"Received chain has {len(received_hops)} hops. Private/internal IP indicators in {private_count} hop(s)."
        rc_rec = "Read from top to bottom for newest to oldest. The oldest trusted server is most useful for origin analysis."
    checks.append(CheckResult("Received chain", rc_status, rc_details, rc_rec))

    if spf_aligned_pass or dkim_aligned_pass:
        align_status = "PASS"
        align_details = (
            f"Domain alignment passed. From domain: {from_domain or 'not found'}, "
            f"SPF aligned pass: {'yes' if spf_aligned_pass else 'no'}, "
            f"DKIM aligned pass: {'yes' if dkim_aligned_pass else 'no'}."
        )
        align_rec = "Good. DMARC normally passes when SPF or DKIM passes and aligns with From."
    elif spf_status in {"FAIL", "WARN"} or dkim_status in {"FAIL", "WARN"} or dmarc_status == "FAIL":
        align_status = "FAIL" if dmarc_status == "FAIL" else "WARN"
        align_details = (
            f"No authenticated aligned identifier was confirmed. From: {from_domain or 'not found'}, "
            f"SPF domain: {smtp_mailfrom_domain or 'not found'} ({spf_align_note}), "
            f"DKIM domains: {', '.join(dkim_domains) or 'not found'}."
        )
        align_rec = "Treat as suspicious unless the sender is verified through another trusted channel."
    else:
        align_status = "UNKNOWN"
        align_details = (
            f"Alignment could not be confirmed. From: {from_domain or 'not found'}, "
            f"SPF domain: {smtp_mailfrom_domain or 'not found'}, "
            f"DKIM domains: {', '.join(dkim_domains) or 'not found'}."
        )
        align_rec = "Use complete headers and check Authentication-Results from the final receiving server."
    checks.append(CheckResult("Domain alignment", align_status, align_details, align_rec))

    derived = {
        "from_domain": from_domain,
        "return_path_domain": return_path_domain,
        "smtp_mailfrom_domain": smtp_mailfrom_domain,
        "dkim_domains": dkim_domains,
        "spf_result": spf_result,
        "dkim_result": dkim_result,
        "dmarc_result": dmarc_result,
        "spf_aligned": spf_aligned,
        "spf_alignment_note": spf_align_note,
        "spf_aligned_pass": spf_aligned_pass,
        "dkim_any_aligned": dkim_any_aligned,
        "dkim_alignment_notes": dkim_alignment_notes,
        "dkim_aligned_pass": dkim_aligned_pass,
        "computed_dmarc_alignment": computed_dmarc_alignment,
    }
    return checks, derived


def severity_score(checks: List[CheckResult]) -> str:
    statuses = [c.status for c in checks]
    if "FAIL" in statuses:
        return "High risk indicators found"
    if "WARN" in statuses:
        return "Needs review"
    if statuses and all(s == "PASS" for s in statuses):
        return "Looks good based on visible headers"
    return "Not enough evidence"


def analyze(raw: str, do_geo: bool, do_whois: bool, do_rdns: bool) -> Dict[str, Any]:
    raw_header = strip_body(raw)
    lines = unfold_headers(raw_header)
    msg = parse_message(raw_header)

    received_headers = get_all_header(msg, "Received")
    # Python email parser may combine differently; fallback to unfolded lines.
    if not received_headers:
        received_headers = [l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("received:")]

    auth_headers = get_all_header(msg, "Authentication-Results") + get_all_header(msg, "ARC-Authentication-Results")
    if not auth_headers:
        auth_headers = [l for l in lines if l.lower().startswith(("authentication-results:", "arc-authentication-results:"))]

    received_spf_headers = get_all_header(msg, "Received-SPF")
    if not received_spf_headers:
        received_spf_headers = [l for l in lines if l.lower().startswith("received-spf:")]

    dkim_headers = get_all_header(msg, "DKIM-Signature")
    if not dkim_headers:
        dkim_headers = [l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("dkim-signature:")]

    from_value = get_first_header(msg, "From")
    to_value = get_first_header(msg, "To")
    subject_value = get_first_header(msg, "Subject")
    date_value = get_first_header(msg, "Date")
    return_path_value = get_first_header(msg, "Return-Path")
    reply_to_value = get_first_header(msg, "Reply-To")
    message_id_value = get_first_header(msg, "Message-ID")

    from_domain = extract_email_domain(from_value)
    return_path_domain = extract_email_domain(return_path_value)

    auth = extract_authentication_results(auth_headers)
    received_spf = parse_received_spf(received_spf_headers)
    dkim_sigs = parse_dkim_signatures(dkim_headers)
    received_hops = build_received_hops(received_headers)

    ips = all_ips_from_headers(lines)
    ip_infos: List[IPInfo] = []
    for ip in ips:
        info = IPInfo(
            ip=ip,
            type=ip_type(ip),
            reverse_dns=reverse_dns(ip, do_rdns),
            geo=geo_lookup(ip, do_geo),
            whois_owner=whois_owner(ip, do_whois),
        )
        ip_infos.append(info)

    public_ips = [i.ip for i in ip_infos if i.type == "Public"]
    origin_ip, origin_source = determine_origin_ip(received_hops, public_ips)

    checks, derived = analyze_checks(
        from_domain, return_path_domain, auth, received_spf, dkim_sigs, received_hops
    )

    status_counts: Dict[str, int] = {}
    for c in checks:
        status_counts[c.status] = status_counts.get(c.status, 0) + 1

    return {
        "tool": "Email Header Security Audit Pro",
        "version": "2.0.0",
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {
            "risk": severity_score(checks),
            "status_counts": status_counts,
            "possible_origin_ip": origin_ip,
            "received_hop_count": len(received_hops),
            "public_ip_count": len(public_ips),
            "all_ip_count": len(ip_infos),
        },
        "basic": {
            "from": from_value,
            "from_domain": from_domain,
            "to": to_value,
            "subject": subject_value,
            "date": date_value,
            "return_path": return_path_value,
            "return_path_domain": return_path_domain,
            "reply_to": reply_to_value,
            "message_id": message_id_value,
        },
        "authentication": {
            "authentication_results_raw": auth_headers,
            "received_spf_raw": received_spf_headers,
            "parsed_authentication_results": auth,
            "received_spf": received_spf,
            "dkim_signatures": dkim_sigs,
        },
        "domain_alignment": derived,
        "checks": [asdict(c) for c in checks],
        "received_chain": [asdict(h) for h in received_hops],
        "ips": [asdict(i) for i in ip_infos],
        "origin_source": origin_source,
        "security_notes": [
            "Gmail, Outlook, Yahoo and many providers usually hide the sender device IP.",
            "The IP shown is often a mail server, relay, VPN, hosting provider, or spam gateway.",
            "Received headers can be spoofed before the first trusted receiving server.",
            "This tool evaluates visible header evidence and Authentication-Results; it does not cryptographically re-verify DKIM.",
            "For final decisions, compare SPF, DKIM, DMARC, Received chain, and domain alignment together.",
        ],
    }


def line_wrap(text: str, width: int = 100) -> str:
    text = safe_text(text)
    if not text:
        return "-"
    return "\n".join(textwrap.wrap(text, width=width, replace_whitespace=False))


def write_txt(report: Dict[str, Any], out_path: str) -> None:
    with open(out_path, "w", encoding="utf-8") as f:
        w = f.write
        w(f"{report['tool']} v{report['version']}\n")
        w(f"Generated: {report['generated_at']}\n")
        w("=" * 90 + "\n\n")

        w("EXECUTIVE SUMMARY\n")
        w("-" * 90 + "\n")
        w(f"Risk: {report['summary']['risk']}\n")
        w(f"Possible origin IP: {report['summary']['possible_origin_ip'] or 'not found'}\n")
        w(f"Received hops: {report['summary']['received_hop_count']}\n")
        w(f"Public IPs: {report['summary']['public_ip_count']}\n")
        w(f"Status counts: {report['summary']['status_counts']}\n\n")

        w("BASIC EMAIL INFO\n")
        w("-" * 90 + "\n")
        for k, v in report["basic"].items():
            w(f"{k}: {v or '-'}\n")
        w("\n")

        w("SECURITY CHECKS\n")
        w("-" * 90 + "\n")
        for c in report["checks"]:
            w(f"[{c['status']}] {c['name']}\n")
            w(f"Details: {line_wrap(c['details'])}\n")
            w(f"Recommendation: {line_wrap(c['recommendation'])}\n\n")

        w("DOMAIN ALIGNMENT\n")
        w("-" * 90 + "\n")
        for k, v in report["domain_alignment"].items():
            w(f"{k}: {v}\n")
        w("\n")

        w("RECEIVED CHAIN\n")
        w("-" * 90 + "\n")
        for h in report["received_chain"]:
            w(f"Hop {h['index']} ({h['order']}):\n")
            w(f"IPs: {', '.join(h['ips']) or '-'}\n")
            w(f"Domains: {', '.join(h['domains']) or '-'}\n")
            w(f"Header: {line_wrap(h['header'], 120)}\n\n")

        w("IP ADDRESSES\n")
        w("-" * 90 + "\n")
        for ip in report["ips"]:
            w(f"{ip['ip']} | {ip['type']} | RDNS: {ip['reverse_dns']} | Geo: {ip['geo']} | Whois: {ip['whois_owner']}\n")
        w("\n")

        w("SECURITY NOTES\n")
        w("-" * 90 + "\n")
        for note in report["security_notes"]:
            w(f"- {note}\n")


def status_color(status: str):
    status = status.upper()
    if status == "PASS":
        return colors.HexColor("#dff0d8")
    if status == "WARN":
        return colors.HexColor("#fcf8e3")
    if status == "FAIL":
        return colors.HexColor("#f2dede")
    if status == "UNKNOWN":
        return colors.HexColor("#eeeeee")
    return colors.white


def p(text: Any, style: ParagraphStyle) -> Paragraph:
    text = safe_text(text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("\n", "<br/>")
    if not text:
        text = "-"
    return Paragraph(text, style)


def add_header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(1.5 * cm, 1.0 * cm, "Email Header Security Audit Pro - Defensive header analysis")
    canvas.drawRightString(A4[0] - 1.5 * cm, 1.0 * cm, f"Page {doc.page}")
    canvas.restoreState()


def write_pdf(report: Dict[str, Any], out_path: str) -> None:
    if not REPORTLAB_AVAILABLE:
        raise RuntimeError("ReportLab is not installed. Run: pip install -r requirements.txt")

    doc = SimpleDocTemplate(
        out_path,
        pagesize=A4,
        rightMargin=1.4 * cm,
        leftMargin=1.4 * cm,
        topMargin=1.4 * cm,
        bottomMargin=1.7 * cm,
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="TitleCenter", parent=styles["Title"], alignment=TA_CENTER, fontSize=20, leading=24, spaceAfter=14))
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="Cell", parent=styles["BodyText"], fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="CellBold", parent=styles["BodyText"], fontName="Helvetica-Bold", fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="H2Custom", parent=styles["Heading2"], spaceBefore=10, spaceAfter=6))

    story: List[Any] = []
    story.append(p("Email Header Security Audit Report", styles["TitleCenter"]))
    story.append(p(f"Generated: {report['generated_at']}", styles["BodyText"]))
    story.append(Spacer(1, 8))

    summary_data = [
        [p("Risk", styles["CellBold"]), p(report["summary"]["risk"], styles["Cell"])],
        [p("Possible origin IP", styles["CellBold"]), p(report["summary"]["possible_origin_ip"] or "not found", styles["Cell"])],
        [p("Received hops", styles["CellBold"]), p(str(report["summary"]["received_hop_count"]), styles["Cell"])],
        [p("Public IPs", styles["CellBold"]), p(str(report["summary"]["public_ip_count"]), styles["Cell"])],
        [p("Status counts", styles["CellBold"]), p(json.dumps(report["summary"]["status_counts"]), styles["Cell"])],
    ]
    tbl = Table(summary_data, colWidths=[4.5 * cm, 12.0 * cm])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eeeeee")),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 10))

    story.append(p("Basic Email Info", styles["H2Custom"]))
    basic_rows = [[p("Field", styles["CellBold"]), p("Value", styles["CellBold"])] ]
    for k, v in report["basic"].items():
        basic_rows.append([p(k, styles["Cell"]), p(v or "-", styles["Cell"])])
    tbl = Table(basic_rows, colWidths=[4.5 * cm, 12.0 * cm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(tbl)

    story.append(p("Security Checks: SPF, DKIM, DMARC, Received Chain, Domain Alignment", styles["H2Custom"]))
    check_rows = [[p("Status", styles["CellBold"]), p("Check", styles["CellBold"]), p("Details", styles["CellBold"]), p("Recommendation", styles["CellBold"])] ]
    row_colors = []
    for idx, c in enumerate(report["checks"], start=1):
        check_rows.append([
            p(c["status"], styles["CellBold"]),
            p(c["name"], styles["CellBold"]),
            p(c["details"], styles["Cell"]),
            p(c["recommendation"], styles["Cell"]),
        ])
        row_colors.append((idx, status_color(c["status"])))
    tbl = Table(check_rows, colWidths=[2.0 * cm, 3.0 * cm, 6.0 * cm, 5.5 * cm], repeatRows=1)
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    for row_idx, bg in row_colors:
        style_cmds.append(("BACKGROUND", (0, row_idx), (-1, row_idx), bg))
    tbl.setStyle(TableStyle(style_cmds))
    story.append(tbl)

    story.append(p("Domain Alignment Details", styles["H2Custom"]))
    align_rows = [[p("Field", styles["CellBold"]), p("Value", styles["CellBold"])] ]
    for k, v in report["domain_alignment"].items():
        align_rows.append([p(k, styles["Cell"]), p(json.dumps(v) if isinstance(v, (list, dict, bool)) else str(v), styles["Cell"])])
    tbl = Table(align_rows, colWidths=[5.0 * cm, 11.5 * cm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(tbl)

    story.append(PageBreak())
    story.append(p("Received Chain", styles["H2Custom"]))
    if report["received_chain"]:
        rec_rows = [[p("Hop", styles["CellBold"]), p("Order", styles["CellBold"]), p("IPs", styles["CellBold"]), p("Header", styles["CellBold"])] ]
        for h in report["received_chain"]:
            rec_rows.append([
                p(str(h["index"]), styles["Cell"]),
                p(h["order"], styles["Cell"]),
                p(", ".join(h["ips"]) or "-", styles["Cell"]),
                p(h["header"], styles["Cell"]),
            ])
        tbl = Table(rec_rows, colWidths=[1.2 * cm, 2.0 * cm, 3.2 * cm, 10.1 * cm], repeatRows=1)
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(tbl)
    else:
        story.append(p("No Received headers found.", styles["BodyText"]))

    story.append(p("IP Addresses", styles["H2Custom"]))
    if report["ips"]:
        ip_rows = [[p("IP", styles["CellBold"]), p("Type", styles["CellBold"]), p("Reverse DNS", styles["CellBold"]), p("Geo / Whois", styles["CellBold"])] ]
        for i in report["ips"]:
            geo_whois = f"Geo: {i['geo']}\nWhois: {i['whois_owner']}"
            ip_rows.append([p(i["ip"], styles["Cell"]), p(i["type"], styles["Cell"]), p(i["reverse_dns"], styles["Cell"]), p(geo_whois, styles["Cell"])])
        tbl = Table(ip_rows, colWidths=[3.0 * cm, 2.2 * cm, 4.8 * cm, 6.5 * cm], repeatRows=1)
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(tbl)
    else:
        story.append(p("No IP addresses found.", styles["BodyText"]))

    story.append(p("Security Notes", styles["H2Custom"]))
    for note in report["security_notes"]:
        story.append(p(f"- {note}", styles["BodyText"]))

    doc.build(story, onFirstPage=add_header_footer, onLaterPages=add_header_footer)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze full email headers for SPF, DKIM, DMARC, Received chain and domain alignment.")
    parser.add_argument("header_file", nargs="?", help="Path to full email header text file")
    parser.add_argument("--stdin", action="store_true", help="Read full header from STDIN")
    parser.add_argument("--out-dir", default="reports", help="Output directory, default: reports")
    parser.add_argument("--prefix", default="email_audit", help="Output filename prefix")
    parser.add_argument("--pdf", action="store_true", help="Generate PDF report")
    parser.add_argument("--json", action="store_true", help="Generate JSON report")
    parser.add_argument("--txt", action="store_true", help="Generate TXT report")
    parser.add_argument("--all", action="store_true", help="Generate TXT, JSON, and PDF reports")
    parser.add_argument("--geo", action="store_true", help="GeoIP lookup for public IPs using ip-api.com")
    parser.add_argument("--whois", action="store_true", help="Whois lookup for public IPs if whois command exists")
    parser.add_argument("--no-rdns", action="store_true", help="Disable reverse DNS lookups")
    args = parser.parse_args()

    if not (args.pdf or args.json or args.txt or args.all):
        # Friendly default: produce everything useful.
        args.all = True

    raw = read_input(args.header_file, args.stdin)
    report = analyze(raw, do_geo=args.geo, do_whois=args.whois, do_rdns=not args.no_rdns)

    out_dir = args.out_dir
    if not os.path.isabs(out_dir):
        # Make paths relative to current working directory, not script dir, for predictable CLI use.
        out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)

    stamp = now_stamp()
    base = os.path.join(out_dir, f"{args.prefix}_{stamp}")
    generated: List[str] = []

    if args.all or args.txt:
        path = base + ".txt"
        write_txt(report, path)
        generated.append(path)

    if args.all or args.json:
        path = base + ".json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        generated.append(path)

    if args.all or args.pdf:
        path = base + ".pdf"
        write_pdf(report, path)
        generated.append(path)

    print("Email Header Security Audit completed.")
    print(f"Risk: {report['summary']['risk']}")
    print(f"Possible origin IP: {report['summary']['possible_origin_ip'] or 'not found'}")
    print("Checks:")
    for c in report["checks"]:
        print(f"  [{c['status']}] {c['name']}")
    print("Generated files:")
    for path in generated:
        print(f"  {path}")


if __name__ == "__main__":
    main()
