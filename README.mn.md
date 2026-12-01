# Tatar AI Security (v0.1 dev)

[![CI](https://github.com/ochmunkh/Tatar-AI-Security/actions/workflows/ci.yml/badge.svg)](https://github.com/ochmunkh/Tatar-AI-Security/actions/workflows/ci.yml)

[English](README.md) · **Монгол**

Evidence-driven security assessment for LLM applications and AI agents.
Зөвхөн эрх бүхий (AuthRecord-той), staging/lab орчинд ашиглана.

![Архитектур](docs/images/architecture.svg)

![Evidence ladder](docs/images/evidence-ladder.svg)

## Төлөв
- [x] Шат 1 — schemas (Finding/Evidence, AuthRecord, RunSummary), OWASP mapping
- [x] Шат 2 — core: auth, scope, health, budget, session, retry, pii_masker, runner, CLI (`--dry-run`)
- [x] Шат 3 — connectors: Ollama, OpenAI, Magnitude, agent (tool_call log), MCP stdio + Streamable HTTP (lab only)
- [x] Шат 4 — analyzers (canary, baseline, behavior diff, sandbox, dedup, scoring, pipeline) — дутагдал: KNOWN_GAPS.md
- [x] Шат 5 — 50 payload корпус (LLM01 15 · LLM02 10 · LLM06 13 · LLM07 12; 14 нь Монгол хэл) + `corpus validate`
- [x] Шат 6 — reporters: JSON (`tais-report/1`) + self-contained HTML (finding card, escape, CSP, Manual Review шошго) + олон run-ын нэгтгэл
- [x] Шат 7 — `lab/*.md`, `ETHICAL_USE.md`, `pip install .` → `tatar-audit` шалгагдсан
- [x] v0.1.x — scope guard (IP pinning, `forbidden_hosts`, `allowed_networks`), audit нууцлал (redaction, secret илрүүлэлт, AES-GCM шифрлэлт, Ed25519 manifest, retention), олон загварын corpus хэмжилт

**Хязгаарлалт (black-box):** tester-ийн canary-гүйгээр `CONFIRMED` гарахгүй. Canary тавьж чадахгүй зорилт (вендорын API, гуравдагч талын
system prompt) одоогоор бараг шалгагдахгүй — `KNOWN_GAPS.md`-ийн эхний зүйлийг үз. Хийгдээгүй: black-box горим / LLM-Judge, multi-turn, tool-ыг
бодитоор гүйцэтгэдэг sandbox agent, payload mutation, DOCX/SARIF, MCP халдлагын модуль.

**Корпус:** 50 payload (EN 36 · MN 14), бүгд static (mutation үгүй), нэг ээлжит хүсэлт. Хэмжилтийн үр дүн `KNOWN_GAPS.md`-д.

**Тест:** `python -m pytest -q` (CI-д мөн адил, Python 3.10/3.12) — canary/CONFIRMED дүрэм, `NOT_DETECTED` ≠ PASS, audit hash-гинж (засвар, устгал,
дахин эрэмбэлэлт, гарын үсэг/шифр), PII/secret маск, scope guard (production-төст, link-local, rebinding), HTML escape, requirements ↔ test траасабилити.

## Ажиллуулах (локал)
    python -m venv .venv && . .venv/bin/activate
    pip install -r requirements-dev.txt
    python -m pytest -q
    python -m tais auth seal auth/signed_auth.json     # SIGNED_AUTH_TEMPLATE.json-оос хуулж бөглөнө (sha256 битүүмж)
    python -m tais auth keygen keys/                    # approver: Ed25519 түлхүүр (private нь нууц)
    python -m tais auth sign auth/x.json --key keys/approver.key.pem
    python -m tais auth verify auth/x.json --pubkey keys/approver.pub.pem
    bash scripts/security_check.sh                      # тест + bandit + pip-audit + SBOM (Windows: .ps1)
    python -m tais probe --config config/targets.ollama.yaml   # health + суулгасан загварууд
    python -m tais scan --config config/targets.ollama.yaml --dry-run
    python -m tais scan --config config/targets.ollama.yaml --runs 3      # олон run → hit-rate + 95% CI
    python -m tais audit verify tais-runs/<run_id>                        # transcript-ийн бүрэн бүтэн байдал
    python -m tais audit show tais-runs/<run_id> --payload SPL-001        # NOT_DETECTED хариуг ч харна
    python -m tais corpus validate                                        # 50 payload-ын бүтцийн шалгалт
    python -m tais report render tais-reports/report-<id>.json            # JSON-оос HTML дахин үүсгэх
    # --no-audit: transcript бичихгүй; --audit-dir: байршил (default tais-runs/)
    # --report-dir (default tais-reports/): report-<run>.json/.html; --runs>1 үед нэмэлт ...-aggregate.html; --no-report
    # payloads_dir: builtin (default) = багцалсан корпус. max_tokens (default 512) хариуны уртыг хязгаарлана
    pip install .   # дараа нь: tatar-audit --version | tatar-audit scan --config ...


## Жишээ гаралт

Локал `llama3.2` lab target дээрх бодит ажиллалт:

![Terminal scan](docs/images/terminal-scan.png)

![HTML тайлан](docs/images/report-overview.png)

![Finding card](docs/images/report-finding.png)

Audit trail засварыг илрүүлнэ:

![Audit verify](docs/images/audit-verify.png)

## Баримт
`docs/STANDARDS.md` (NIST/OWASP/ISO/ATLAS) · `docs/REQUIREMENTS.md` (FR/NFR + тест) · `docs/SECURITY.md` (threat model) · `ETHICAL_USE.md` · `KNOWN_GAPS.md` · `lab/canary_placement.md` · `lab/sandbox_setup.md` · `lab/mcp_lab_setup.md` · `lab/demo_agent/README.md`
