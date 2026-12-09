# ClickHouse Sec Guard

Zero-dependency **ClickHouse `config.xml` & `users.xml` OLAP Security Hardening Auditor** — available as both a **100% client-side web studio** and a **Python 3 CLI** for CI/CD gates.

- **Live Web Auditor (100% client-side, zero upload):** https://ontechnologyco.github.io/clickhouse-sec-guard/
- **GitHub Release (`v1.0.0`):** https://github.com/OnTechnologyCo/clickhouse-sec-guard/releases/tag/v1.0.0

## 8 Built-In Security Rules (`CHK-001` – `CHK-008`)

| Rule ID | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `CHK-001` | CRITICAL | Credential Hashing | Flags empty or plaintext `<password>` tags instead of `<password_sha256_hex>` |
| `CHK-002` | CRITICAL | Wildcard Network Listen | Blocks `<listen_host>::</listen_host>` and `0.0.0.0` |
| `CHK-003` | CRITICAL | Transport Encryption (TLS) | Verifies `<https_port>`/`<tcp_port_secure>` and `<openSSL>` block |
| `CHK-004` | HIGH | OpenSSL Protocol & Cert Hygiene | Flags `<verificationMode>none</verificationMode>` and missing `<disableProtocols>` for `tlsv1,tlsv1_1` |
| `CHK-005` | HIGH | Unrestricted User Networks | Flags wildcard `<ip>::/0</ip>` and `0.0.0.0/0` in user `<networks>` |
| `CHK-006` | HIGH | Default User Privilege Escalation | Flags `<access_management>1</access_management>` inside `<default>` |
| `CHK-007` | MEDIUM | Inter-Server Replication Auth | Flags `<interserver_http_port>` lacking `<interserver_http_credentials>` or `<secret>` |
| `CHK-008` | MEDIUM | Query DoS & Resource Quotas | Verifies `<max_memory_usage>` and `<max_execution_time>` limits |

## Quick Start (CLI)

Requires Python 3.9+ (zero external dependencies):

```bash
python cli/clickhouse_sec_guard.py samples/hardened_clickhouse.xml
python cli/clickhouse_sec_guard.py samples/vulnerable_clickhouse.xml --json
python cli/clickhouse_sec_guard.py /etc/clickhouse-server/config.xml --min-score 85
```

## Run Unit Tests

```bash
python -m unittest discover -v
```

## License

MIT — see [LICENSE](LICENSE).
