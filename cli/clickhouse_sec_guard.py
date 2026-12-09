#!/usr/bin/env python3
"""ClickHouse Sec Guard — Zero-Dependency config.xml & users.xml Security Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
PLAINTEXT_OR_EMPTY_PW_RE = re.compile(r"<password\b[^>]*>.*?</password>|<password\s*/>", re.IGNORECASE | re.DOTALL)
WILDCARD_LISTEN_RE = re.compile(r"<listen_host>\s*(::|0\.0\.0\.0)\s*</listen_host>", re.IGNORECASE)
TLS_PORT_RE = re.compile(r"<(https_port|tcp_port_secure|tcps_port)\b[^>]*>\s*\d+\s*</\1>", re.IGNORECASE)
OPENSSL_BLOCK_RE = re.compile(r"<openSSL\b", re.IGNORECASE)
VERIFY_NONE_RE = re.compile(r"<verificationMode>\s*none\s*</verificationMode>", re.IGNORECASE)
DISABLE_PROTOS_RE = re.compile(r"<disableProtocols>(.*?)</disableProtocols>", re.IGNORECASE | re.DOTALL)
WILDCARD_USER_IP_RE = re.compile(r"<ip>\s*(::/0|0\.0\.0\.0/0)\s*</ip>", re.IGNORECASE)
DEFAULT_USER_BLOCK_RE = re.compile(r"<default\b[^>]*>(.*?)</default>", re.IGNORECASE | re.DOTALL)
ACCESS_MGMT_1_RE = re.compile(r"<access_management>\s*1\s*</access_management>", re.IGNORECASE)
INTERSERVER_PORT_RE = re.compile(r"<interserver_http_port>\s*\d+\s*</interserver_http_port>", re.IGNORECASE)
INTERSERVER_AUTH_RE = re.compile(r"<(interserver_http_credentials|secret)\b", re.IGNORECASE)
MAX_MEM_RE = re.compile(r"<max_memory_usage>\s*\d+\s*</max_memory_usage>", re.IGNORECASE)
MAX_EXEC_RE = re.compile(r"<max_execution_time>\s*\d+\s*</max_execution_time>", re.IGNORECASE)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def audit_clickhouse_xml(text: str) -> Dict[str, Any]:
    cleaned = COMMENT_RE.sub("", text)
    lines = text.splitlines()
    findings: List[Finding] = []

    # CHK-001: Empty or Plaintext <password>
    if PLAINTEXT_OR_EMPTY_PW_RE.search(cleaned):
        findings.append(
            Finding(
                rule_id="CHK-001",
                severity="CRITICAL",
                category="Credential Hashing",
                message="Empty or plaintext <password> element detected in XML config.",
                remediation="Replace <password> with <password_sha256_hex> (64-char SHA-256 hex digest).",
            )
        )

    # CHK-002: Wildcard <listen_host>
    if WILDCARD_LISTEN_RE.search(cleaned):
        findings.append(
            Finding(
                rule_id="CHK-002",
                severity="CRITICAL",
                category="Wildcard Network Listen",
                message="Wildcard <listen_host> ('::' or '0.0.0.0') exposes ClickHouse to all interfaces.",
                remediation="Bind <listen_host> strictly to '127.0.0.1', '::1', or private VPC IP addresses.",
            )
        )

    # CHK-003: Missing TLS Port / OpenSSL Block
    if not TLS_PORT_RE.search(cleaned) or not OPENSSL_BLOCK_RE.search(cleaned):
        findings.append(
            Finding(
                rule_id="CHK-003",
                severity="CRITICAL",
                category="Transport Encryption (TLS)",
                message="Missing <https_port>/<tcp_port_secure> or <openSSL> TLS configuration.",
                remediation="Configure <https_port>8443</https_port>, <tcp_port_secure>9440</tcp_port_secure>, and <openSSL> certificates.",
            )
        )

    # CHK-004: Weak OpenSSL Verification / Legacy Protocols
    dp_match = DISABLE_PROTOS_RE.search(cleaned)
    dp_text = dp_match.group(1).lower() if dp_match else ""
    legacy_not_disabled = not ("tlsv1" in dp_text and "tlsv1_1" in dp_text)
    if VERIFY_NONE_RE.search(cleaned) or legacy_not_disabled:
        reasons = []
        if VERIFY_NONE_RE.search(cleaned):
            reasons.append("<verificationMode>none</verificationMode> disables peer cert checks")
        if legacy_not_disabled:
            reasons.append("<disableProtocols> does not disable both tlsv1 and tlsv1_1")
        findings.append(
            Finding(
                rule_id="CHK-004",
                severity="HIGH",
                category="OpenSSL Protocol & Cert Hygiene",
                message=f"Weak OpenSSL settings: {'; '.join(reasons)}.",
                remediation="Set <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols> and use strict verificationMode.",
            )
        )

    # CHK-005: Unrestricted User IP Allowlist
    if WILDCARD_USER_IP_RE.search(cleaned):
        findings.append(
            Finding(
                rule_id="CHK-005",
                severity="HIGH",
                category="Unrestricted User Networks",
                message="User <networks> allows wildcard IP range ('::/0' or '0.0.0.0/0').",
                remediation="Restrict <networks><ip> to explicit app subnets or loopback ('127.0.0.1').",
            )
        )

    # CHK-006: Default User Admin Escalation
    def_match = DEFAULT_USER_BLOCK_RE.search(cleaned)
    if def_match and ACCESS_MGMT_1_RE.search(def_match.group(1)):
        findings.append(
            Finding(
                rule_id="CHK-006",
                severity="HIGH",
                category="Default User Privilege Escalation",
                message="<default> user has <access_management>1</access_management> enabled.",
                remediation="Remove <access_management> from <default> (or disable <default remove=\"1\"/>) and use a dedicated RBAC admin.",
            )
        )

    # CHK-007: Unauthenticated Inter-Server Replication
    if INTERSERVER_PORT_RE.search(cleaned) and not INTERSERVER_AUTH_RE.search(cleaned):
        findings.append(
            Finding(
                rule_id="CHK-007",
                severity="MEDIUM",
                category="Inter-Server Replication Auth",
                message="<interserver_http_port> is configured without <interserver_http_credentials> or cluster <secret>.",
                remediation="Configure <interserver_http_credentials> or <secret> for authenticated shard/replica sync.",
            )
        )

    # CHK-008: Missing Query Resource Quotas
    if not MAX_MEM_RE.search(cleaned) or not MAX_EXEC_RE.search(cleaned):
        missing = []
        if not MAX_MEM_RE.search(cleaned):
            missing.append("<max_memory_usage>")
        if not MAX_EXEC_RE.search(cleaned):
            missing.append("<max_execution_time>")
        findings.append(
            Finding(
                rule_id="CHK-008",
                severity="MEDIUM",
                category="Query DoS & Resource Quotas",
                message=f"Missing query resource guardrail(s): {', '.join(missing)}.",
                remediation="Set <max_memory_usage> and <max_execution_time> in profiles to prevent OOM/DoS queries.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "CLICKHOUSE_HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "AT_RISK"

    return {
        "lineCount": len(lines),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ClickHouse Sec Guard — Zero-Dependency config.xml & users.xml Security Auditor"
    )
    parser.add_argument("xml_file", help="Path to ClickHouse config.xml or users.xml")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.xml_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    text = path.read_text(encoding="utf-8-sig")
    report = audit_clickhouse_xml(text)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"ClickHouse Sec Guard — {path.name}")
        print(
            f"Lines: {report['lineCount']} | Score: {report['score']}/100 ({report['grade']}) | "
            f"Findings: {report['findingCount']}"
        )
        if not report["findings"]:
            print("PASS: ClickHouse XML satisfies all 8 OLAP security & hardening checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
