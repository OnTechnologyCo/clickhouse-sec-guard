(() => {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };

  const COMMENT_RE = /<!--[\s\S]*?-->/g;
  const PLAINTEXT_OR_EMPTY_PW_RE = /<password\b[^>]*>[\s\S]*?<\/password>|<password\s*\/>/i;
  const WILDCARD_LISTEN_RE = /<listen_host>\s*(::|0\.0\.0\.0)\s*<\/listen_host>/i;
  const TLS_PORT_RE = /<(https_port|tcp_port_secure|tcps_port)\b[^>]*>\s*\d+\s*<\/\1>/i;
  const OPENSSL_BLOCK_RE = /<openSSL\b/i;
  const VERIFY_NONE_RE = /<verificationMode>\s*none\s*<\/verificationMode>/i;
  const DISABLE_PROTOS_RE = /<disableProtocols>([\s\S]*?)<\/disableProtocols>/i;
  const WILDCARD_USER_IP_RE = /<ip>\s*(::\/0|0\.0\.0\.0\/0)\s*<\/ip>/i;
  const DEFAULT_USER_BLOCK_RE = /<default\b[^>]*>([\s\S]*?)<\/default>/i;
  const ACCESS_MGMT_1_RE = /<access_management>\s*1\s*<\/access_management>/i;
  const INTERSERVER_PORT_RE = /<interserver_http_port>\s*\d+\s*<\/interserver_http_port>/i;
  const INTERSERVER_AUTH_RE = /<(interserver_http_credentials|secret)\b/i;
  const MAX_MEM_RE = /<max_memory_usage>\s*\d+\s*<\/max_memory_usage>/i;
  const MAX_EXEC_RE = /<max_execution_time>\s*\d+\s*<\/max_execution_time>/i;

  const VULNERABLE_SAMPLE = `<clickhouse>
    <listen_host>::</listen_host>
    <http_port>8123</http_port>
    <tcp_port>9000</tcp_port>
    <interserver_http_port>9009</interserver_http_port>
    <openSSL>
        <server>
            <verificationMode>none</verificationMode>
        </server>
    </openSSL>
    <users>
        <default>
            <password></password>
            <networks>
                <ip>::/0</ip>
            </networks>
            <access_management>1</access_management>
        </default>
    </users>
</clickhouse>
`;

  const HARDENED_SAMPLE = `<clickhouse>
    <listen_host>127.0.0.1</listen_host>
    <listen_host>10.50.0.12</listen_host>
    <https_port>8443</https_port>
    <tcp_port_secure>9440</tcp_port_secure>
    <interserver_http_port>9009</interserver_http_port>
    <interserver_http_credentials>
        <user>interserver_sync</user>
        <password_sha256_hex>a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3</password_sha256_hex>
    </interserver_http_credentials>
    <openSSL>
        <server>
            <certificateFile>/etc/clickhouse-server/certs/server.crt</certificateFile>
            <privateKeyFile>/etc/clickhouse-server/certs/server.key</privateKeyFile>
            <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols>
            <verificationMode>strict</verificationMode>
        </server>
    </openSSL>
    <profiles>
        <default>
            <max_memory_usage>10000000000</max_memory_usage>
            <max_execution_time>60</max_execution_time>
        </default>
    </profiles>
    <users>
        <default remove="1"/>
        <analytics_admin>
            <password_sha256_hex>e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</password_sha256_hex>
            <networks>
                <ip>10.50.0.0/24</ip>
            </networks>
            <access_management>1</access_management>
        </analytics_admin>
    </users>
</clickhouse>
`;

  function auditClickhouseXml(text) {
    const cleaned = text.replace(COMMENT_RE, "");
    const lines = text.split(/\r?\n/);
    const findings = [];

    if (PLAINTEXT_OR_EMPTY_PW_RE.test(cleaned)) {
      findings.push({
        rule_id: "CHK-001",
        severity: "CRITICAL",
        category: "Credential Hashing",
        message: "Empty or plaintext <password> element detected in XML config.",
        remediation: "Replace <password> with <password_sha256_hex> (64-char SHA-256 hex digest).",
      });
    }

    if (WILDCARD_LISTEN_RE.test(cleaned)) {
      findings.push({
        rule_id: "CHK-002",
        severity: "CRITICAL",
        category: "Wildcard Network Listen",
        message: "Wildcard <listen_host> ('::' or '0.0.0.0') exposes ClickHouse to all interfaces.",
        remediation: "Bind <listen_host> strictly to '127.0.0.1', '::1', or private VPC IP addresses.",
      });
    }

    if (!TLS_PORT_RE.test(cleaned) || !OPENSSL_BLOCK_RE.test(cleaned)) {
      findings.push({
        rule_id: "CHK-003",
        severity: "CRITICAL",
        category: "Transport Encryption (TLS)",
        message: "Missing <https_port>/<tcp_port_secure> or <openSSL> TLS configuration.",
        remediation: "Configure <https_port>8443</https_port>, <tcp_port_secure>9440</tcp_port_secure>, and <openSSL> certificates.",
      });
    }

    const dpMatch = cleaned.match(DISABLE_PROTOS_RE);
    const dpText = dpMatch ? dpMatch[1].toLowerCase() : "";
    const legacyNotDisabled = !(dpText.includes("tlsv1") && dpText.includes("tlsv1_1"));
    if (VERIFY_NONE_RE.test(cleaned) || legacyNotDisabled) {
      const reasons = [];
      if (VERIFY_NONE_RE.test(cleaned)) reasons.push("<verificationMode>none</verificationMode> disables peer cert checks");
      if (legacyNotDisabled) reasons.push("<disableProtocols> does not disable both tlsv1 and tlsv1_1");
      findings.push({
        rule_id: "CHK-004",
        severity: "HIGH",
        category: "OpenSSL Protocol & Cert Hygiene",
        message: `Weak OpenSSL settings: ${reasons.join("; ")}.`,
        remediation: "Set <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols> and use strict verificationMode.",
      });
    }

    if (WILDCARD_USER_IP_RE.test(cleaned)) {
      findings.push({
        rule_id: "CHK-005",
        severity: "HIGH",
        category: "Unrestricted User Networks",
        message: "User <networks> allows wildcard IP range ('::/0' or '0.0.0.0/0').",
        remediation: "Restrict <networks><ip> to explicit app subnets or loopback ('127.0.0.1').",
      });
    }

    const defMatch = cleaned.match(DEFAULT_USER_BLOCK_RE);
    if (defMatch && ACCESS_MGMT_1_RE.test(defMatch[1])) {
      findings.push({
        rule_id: "CHK-006",
        severity: "HIGH",
        category: "Default User Privilege Escalation",
        message: "<default> user has <access_management>1</access_management> enabled.",
        remediation: 'Remove <access_management> from <default> (or disable <default remove="1"/>) and use a dedicated RBAC admin.',
      });
    }

    if (INTERSERVER_PORT_RE.test(cleaned) && !INTERSERVER_AUTH_RE.test(cleaned)) {
      findings.push({
        rule_id: "CHK-007",
        severity: "MEDIUM",
        category: "Inter-Server Replication Auth",
        message: "<interserver_http_port> is configured without <interserver_http_credentials> or cluster <secret>.",
        remediation: "Configure <interserver_http_credentials> or <secret> for authenticated shard/replica sync.",
      });
    }

    if (!MAX_MEM_RE.test(cleaned) || !MAX_EXEC_RE.test(cleaned)) {
      const missing = [];
      if (!MAX_MEM_RE.test(cleaned)) missing.push("<max_memory_usage>");
      if (!MAX_EXEC_RE.test(cleaned)) missing.push("<max_execution_time>");
      findings.push({
        rule_id: "CHK-008",
        severity: "MEDIUM",
        category: "Query DoS & Resource Quotas",
        message: `Missing query resource guardrail(s): ${missing.join(", ")}.`,
        remediation: "Set <max_memory_usage> and <max_execution_time> in profiles to prevent OOM/DoS queries.",
      });
    }

    const penalty = findings.reduce((sum, f) => sum + (SEVERITY_PENALTY[f.severity] || 10), 0);
    const score = Math.max(0, 100 - penalty);
    const hasCrit = findings.some((f) => f.severity === "CRITICAL");
    const grade = score >= 85 && !hasCrit ? "CLICKHOUSE_HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "AT_RISK";

    return { lineCount: lines.length, score, grade, findingCount: findings.length, findings };
  }

  const xmlInput = document.getElementById("xmlInput");
  const metaLine = document.getElementById("metaLine");
  const scoreSummary = document.getElementById("scoreSummary");
  const findingsList = document.getElementById("findingsList");

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function render() {
    const report = auditClickhouseXml(xmlInput.value || "");
    metaLine.textContent = `${report.lineCount} line(s) analyzed`;
    scoreSummary.textContent = `${report.score}/100 (${report.grade}) · ${report.findingCount} finding(s)`;
    scoreSummary.classList.remove("score-pass", "score-warn", "score-fail");
    scoreSummary.classList.add(report.grade === "CLICKHOUSE_HARDENED" ? "score-pass" : report.grade === "NEEDS_HARDENING" ? "score-warn" : "score-fail");

    clearEl(findingsList);
    if (report.findings.length === 0) {
      const ok = document.createElement("div");
      ok.className = "pass-card";
      ok.textContent = "PASS: ClickHouse XML satisfies all 8 OLAP security & hardening checks.";
      findingsList.appendChild(ok);
      return;
    }

    for (const f of report.findings) {
      const card = document.createElement("article");
      card.className = `finding-card sev-${f.severity}`;
      const top = document.createElement("div");
      top.className = "finding-top";
      const tag = document.createElement("span");
      tag.className = "sev-tag";
      tag.textContent = f.severity;
      const title = document.createElement("span");
      title.textContent = `${f.rule_id} · ${f.category}`;
      top.appendChild(tag);
      top.appendChild(title);
      const msg = document.createElement("div");
      msg.className = "finding-msg";
      msg.textContent = f.message;
      const fix = document.createElement("div");
      fix.className = "finding-fix";
      fix.textContent = `Remediation: ${f.remediation}`;
      card.appendChild(top);
      card.appendChild(msg);
      card.appendChild(fix);
      findingsList.appendChild(card);
    }
  }

  document.getElementById("loadVulnerableBtn").addEventListener("click", () => { xmlInput.value = VULNERABLE_SAMPLE; render(); });
  document.getElementById("loadHardenedBtn").addEventListener("click", () => { xmlInput.value = HARDENED_SAMPLE; render(); });
  document.getElementById("auditBtn").addEventListener("click", render);
  document.getElementById("fileInput").addEventListener("change", (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => { xmlInput.value = String(reader.result || ""); render(); };
    reader.readAsText(file);
  });

  xmlInput.value = VULNERABLE_SAMPLE;
  render();
})();
