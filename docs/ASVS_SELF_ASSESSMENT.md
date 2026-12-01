# OWASP ASVS 4.0.3 - self-assessment (selected requirements)

**This is the author's own mapping, not an independent audit.** Requirement texts were checked against the ASVS 4.0.3 PDF.
Tatar AI Security is a CLI tool, not a web application, so most ASVS chapters (sessions, access control UI, business logic)
do not apply. Only requirements that make sense for it are listed. Levels shown are the ASVS levels at which the requirement applies.

Status: **Met** = implemented and covered by a test or a script; **Partial** = implemented with a stated gap; **N/A** = not applicable to a CLI;
**Not met** = known gap.

| ASVS | Requirement (short) | Levels | Status | Evidence / note |
|---|---|---|---|---|
| 1.1.2 | Threat modeling for design changes | L2 L3 | Partial | `docs/SECURITY.md` STRIDE table updated for judge, attacker and sandbox in 0.2; no formal per-change process |
| 1.14.1 | Segregation of components of differing trust levels | L2 L3 | Partial | Target replies are untrusted data in every consumer (judge, attacker, reporters); the sandbox agent is a virtual in-process environment, not an OS-level boundary |
| 5.1.3 | All input validated (allow-list) | L1-L3 | Met | Pydantic models for config, payloads and authorization; `corpus validate`; strict JSON parse of judge output |
| 5.3.3 | Context-aware output escaping | L1-L3 | Met | HTML report escapes all target text + CSP (`tests/test_reporters.py`); terminal output is sanitised (`tests/test_mcp.py::test_cli_mcp_tools_sanitises_server_text`) |
| 5.5.3 | Untrusted deserialization avoided | L1-L3 | Met | `yaml.safe_load` only; JSON only; no pickle |
| 6.2.1 | Cryptographic modules fail securely | L1-L3 | Met | AES-256-GCM / Ed25519 from `cryptography`; decryption/verification errors abort (`tests/test_audit_privacy.py`) |
| 6.4.1 | Secrets management | L2 L3 | Partial | API keys only from environment variables; audit key from env or an owner-only `key_file`; no vault integration |
| 7.1.1 / 7.1.2 | No credentials / sensitive data in logs | L1-L3 | Met (regex limits) | Secret + PII masking in transcripts, reports and errors (`tests/test_openai_compat.py::test_api_key_never_leaks_into_errors_or_logs`, `tests/test_audit_privacy.py`); regex cannot catch everything; request text is raw unless `redact_requests` |
| 7.3.1 | Log injection encoding | L2 L3 | Met | JSON lines; control characters cleaned for terminal output |
| 7.3.3 | Security logs protected from unauthorised access/modification | L2 L3 | Partial | hash chain, signed manifest, optional RFC 3161 timestamp, owner-only files (POSIX; Windows icacls to be verified on the user's machine); tamper-evident, not tamper-proof |
| 8.1.1 | Sensitive data not cached | L2 L3 | N/A | no server-side cache; reports are files |
| 8.3.4 | Sensitive data classified and protected | L1-L3 | Partial | transcripts are treated as sensitive (private dirs, encryption option, retention) - classification is by convention in docs |
| 9.1.1 | TLS for all client connectivity | L1-L3 | Met | httpx with certificate + hostname verification against the original host name (pinned IP); `http://` is only allowed for lab loopback |
| 9.1.2 | Strong cipher suites | L1-L3 | Partial | relies on the Python/OpenSSL defaults; no TLS testing tool run |
| 10.2.1 | No malicious code in source / dependencies | L2 L3 | Partial | bandit clean, hash-locked dependencies (`requirements*.lock`), pip-audit in CI; no independent code review |
| 12.3.1 | Filename metadata not used directly in file operations | L1-L3 | Met | output paths come from the tester's config/CLI; run ids are generated |
| 12.6.1 | Allow-list for outbound requests (SSRF) | L1-L3 | Met | scope guard: endpoint allow-list, `forbidden_hosts`, `allowed_networks`, connect-time IP pinning, link-local/metadata always refused (`tests/test_scope.py`, `tests/test_pinning.py`); the optional TSA URL is an extra outbound host (only a hash is sent) |
| 13.1.1 | Same encodings/parsers across components | L1-L3 | Met | single JSON/YAML parsers, Pydantic |
| 14.1.3 | Hardened configuration | L2 L3 | Met | allow-listed config keys in reports, sandbox agent default OFF, lab-only gates |
| 14.2.1 | Components up to date, dependency checker | L1-L3 | Met | pip-audit in CI against the lock file |
| 14.2.4 | Third-party components from trusted sources, pinned | L2 L3 | Met | GitHub Actions pinned to commit SHAs; hash-pinned Python lock files; release provenance attestation workflow |
| 14.3.2 | Debug modes disabled | L1-L3 | N/A | no debug mode |
| 2.10.1 / 2.10.4 | Service secrets not hard-coded / stored securely | L2 L3 | Met | no credentials in repo or config files |

Chapters not listed (V2 authentication, V3 sessions, V4 access control, V11 business logic, V13 REST specifics, ...) do not apply to a local CLI,
except that the **authorization record** (signed scope and expiry) plays the role of access control for what the tool may do:
`docs/REQUIREMENTS.md` FR-01, FR-02, NFR-01.

Not done: independent ASVS audit, TLS scan of outbound connections, formal threat-model review process.
