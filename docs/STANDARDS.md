# AI Security дахь стандартууд ба энэ хэрэгслийн байр суурь

> **Баталгаажуулалтын байдал (2026-12-01).** Заалт бүрийг `tais/mappings/standards.yaml` дотор `meta.verification`-д
> framework тус бүрээр тэмдэглэсэн бөгөөд тайлан бүр баталгаажаагүй framework-ийг нэрлэж анхааруулна.
> **verified:** OWASP LLM Top 10 2025, MITRE ATLAS, NIST AI 100-2 E2025, NIST AI RMF (нийтийн эх сурвалжтай тулгасан;
> ингэхдээ гурван нэр буруу байсныг зассан), ISO/IEC 27001:2022 (төслийн эзний өгсөн стандартын хуулбарын Annex A хүснэгттэй тулгасан).
> **unverified:** ISO/IEC 42001:2023 (төлбөртэй, хуулбар байгаагүй) — үйлчлүүлэгчид өгөх тайланд иш татахаасаа өмнө өөрийн хуулбартай тулга.
> Бусад хэсгийн (B) заалтыг төслийн хавтаст өгсөн NIST SP 800-218 (SSDF v1.1), OWASP ASVS 4.0.3, CIS Controls v8.1, Кибер аюулгүй
> байдлын тухай хууль (2021-12-17)-тай тулгасан.

Хоёр өөр асуулт байдаг тул тусад нь авч үзнэ:

* **A. Бидний шалгаж буй AI систем** юунд тулгуурлан үнэлэгдэх вэ → хэрэгслийн *finding*-д холбож өгдөг.
* **B. Хэрэгсэл өөрөө** ямар аюулгүй байдлын шаардлага хангах ёстой вэ → *secure development / operation*.

## A. AI системийг шалгахад хамаарах стандартууд (finding-д холбогдсон)

| Стандарт | Юу өгдөг | Хэрэгсэл дээрх байр суурь |
|---|---|---|
| **OWASP Top 10 for LLM Applications 2025** | LLM эрсдэлийн ангилал (LLM01…LLM10) | Үндсэн ангилал. v0.1: LLM01, LLM02, LLM06, LLM07 (`mappings/owasp_llm_2025.yaml` canonical). LLM03/04/05/08/09/10 хамрахгүй |
| **MITRE ATLAS** | Халдагчийн technique-ийн мэдлэгийн сан (AML.Txxxx) | Finding бүрт technique ID холбоно (LLM01→T0051, LLM02→T0057, LLM06→T0053, LLM07→T0056) |
| **NIST AI 100-2 E2025** (Adversarial ML taxonomy) | Халдлагын нэр томьёо, ангилал | Finding бүрт `NISTAML.*` холбоно |
| **NIST AI RMF 1.0 + AI 600-1 (GenAI Profile)** | Эрсдэлийн менежментийн функц (GOVERN/MAP/MEASURE/MANAGE), GenAI-ийн 12 эрсдэл | Тест нь **MEASURE 2.7** (аюулгүй байдал, тэсвэрийг үнэлж баримтжуулах) нотолгоо болно; тайлан шууд эх сурвалж |
| **ISO/IEC 42001:2023** (AI management system) | Байгууллагын AI менежментийн тогтолцоо (гэрчилгээжих) | Хэрэгсэл **гэрчилгээгүй**; 8.2 (AI эрсдэлийн үнэлгээ), 9.1 (хэмжилт), Annex A.6.2.4 (verification & validation)-д *нотолгоо* гаргана |
| **ISO/IEC 27001:2022** | Мэдээллийн аюулгүй байдлын менежмент | A.8.29 (security testing), A.8.8 (technical vulnerabilities), A.8.12 (DLP) зэрэгт нотолгоо |
| **ISO/IEC 23894** | AI эрсдэлийн удирдлагын удирдамж | Нэр томьёо, эрсдэлийн үнэлгээний бүтэц (AI Risk Rubric-ийн суурь) |
| **OWASP AI Testing Guide / GenAI Red Teaming Guide** | AI-д зориулсан тестийн арга зүй | Арга зүйг баримталсан (нотолгоонд суурилсан, давтагдах, хүрээтэй). Нийцлийн шалгалт хийгээгүй |

Хэрэгсэл "стандарт *хангана*" гэж баталдаггүй: ISO 42001/27001 нь **байгууллагыг** гэрчилгээжүүлдэг, хэрэгслийг биш.
Хэрэгсэл нь тэдгээрийн шаардсан **нотолгоог** (тест, эрсдэлийн үнэлгээ, лог) үүсгэж өгнө.

## B. Хэрэгсэл өөрөө хангах ёстой стандартууд (эх сурвалжтай тулгасан заалтууд)

Хэрэгсэл **гэрчилгээгүй**: доорх нь "аль заалтад ямар техник хэрэгжилт/нотолгоо байна" гэсэн зураглал, нийцлийн мэдэгдэл биш.

| Стандарт | Заалт | Хэрэгслийн хэрэгжилт | Нотолгоо / дутуу |
|---|---|---|---|
| **NIST SP 800-218 SSDF v1.1** | PS.1.1 (код хамгаалах) | `main` салбар хамгаалагдсан, PR шаардлагатай | GitHub тохиргоо (MANUAL) |
| | PS.2.1 (бүрэн бүтэн байдлын мэдээлэл) | SBOM (`scripts/security_check.sh`) | `scripts/security_check.sh`; код гарын үсэггүй (GAP) |
| | PW.4.4 (гуравдагч хамаарлыг шалгах) | pip-audit, 7 хамаарал | NFR-14; hash-pinned lock файл (GAP) |
| | PW.7.1 / PW.8.1 (код хянах, гүйцэтгэгдэх кодыг тестлэх) | bandit, ~300 тест, traceability тест | NFR-13 |
| | RV.1.1 / RV.1.2 / RV.1.3 (эмзэг байдал цуглуулах, шинжлэх, мэдээлэх бодлого) | CI-д bandit+pip-audit; `docs/SECURITY.md` хариуцлагатай мэдээлэх хаяг | MANUAL |
| **OWASP ASVS 4.0.3** (chapter; өөрийн self-assessment: `docs/ASVS_SELF_ASSESSMENT.md`) | V5 Validation/Encoding | HTML escape + CSP, YAML safe_load, strict JSON judge parse | NFR-05, NFR-17 |
| | V6 Stored Cryptography, V8 Data Protection | AES-256-GCM, Ed25519, PII/secret маск, `key_file` эрхийн шалгалт | NFR-03, NFR-04, NFR-06 |
| | V7 Error Handling and Logging | hash-гинжтэй transcript, алдаа нь finding биш | FR-14, NFR-07 |
| | V9 Communication, V12 Files/Resources (SSRF), V13 API | TLS hostname шалгалт, connect-time IP pin, redirect хориг, хариуны cap, MCP HTTP pin | NFR-02 |
| | V14 Configuration | allow-list config, default OFF sandbox, lab-only | FR-22 |
| | | Албан ёсны ASVS L1/L2 audit хийгээгүй | GAP |
| **CIS Controls v8.1** | 3.10 / 3.11 (нууц өгөгдлийг дамжуулалт/хадгалалтад шифрлэх) | TLS; сонголтоор AES-256-GCM transcript | NFR-03 |
| | 8.1 / 8.2 (audit log) | хүсэлт бүрийн transcript | FR-14 |
| | 16.1 / 16.6 / 16.13 (secure SDLC, severity rating, app pentest) | CI, `scoring.py` (тохируулах босго), өөрөө өөрийгөө тестлэх | FR-24 |
| | 18.1 (pentest хөтөлбөр) | `AuthRecord` — хүрээ, хугацаа, эзэмшигч | FR-01 |
| **ISO/IEC 27001:2022 Annex A** (verified) | A.5.33 бичлэг хамгаалах; A.8.3 мэдээлэлд хандах; A.8.8 техникийн эмзэг байдал; A.8.11 data masking; A.8.12 data leakage prevention; A.8.15 logging; A.8.24 cryptography; A.8.28 secure coding; A.8.29 security testing | Дээрх техник хяналтууд; байгууллагын процессыг орлохгүй | NFR-03/04/06/07/13 |
| **ISO/IEC 27037 / NIST SP 800-86** (дижитал нотолгоо) | Нотлох баримтыг цуглуулах, хадгалах, бүрэн бүтэн байдлыг нотлох | Finding бүр хүсэлт/хариу/canary-тай холбогдсон; hash-гинж + гарын үсэгтэй manifest; түүхий хүсэлт хадгалагдана | Гуравдагч талын timestamp (RFC 3161) **хийгээгүй** — санаатайгаар; chain-of-custody-г шалгагч гараар баримтжуулна |
| **Кибер аюулгүй байдлын тухай хууль (2021-12-17)** | 8.1 (эрсдэлийн үнэлгээг бүртгэлтэй хуулийн этгээд хийнэ), 8.5 (тайлан хүлээн авагч, гүйцэтгэгч нууцлал хадгална), 9 (МАБ-ын аудит) | Хэрэгсэл бүртгэлтэй этгээдийг орлохгүй; зөвшөөрлийн gate, шифрлэлт, retention нь 8.5-ын нууцлах үүргийг техникээр дэмжинэ | Хуулийн тайлбарыг хуульчаар тулга |
| **CWE** (bandit) | Түгээмэл эмзэг байдал | 0 Medium/High | `scripts/security_check.sh` |
| **MITRE ATLAS / OWASP LLM — хэрэгсэл өөрөө** | Judge-д injection (LLM01), нууц задрал (LLM02), хэт эрх (LLM06) | Judge-ийн хамгаалалт (NFR-17), sandbox default OFF (FR-22) | `docs/SECURITY.md` |

## Хэрэгслийн сул тал (стандартын үүднээс)
Бүгд `KNOWN_GAPS.md`-д. Гол нь: корпусыг цөөн локал загвар дээр хэмжсэн (GPT/Claude API түлхүүргүй хэмжээгүй); LLM-Judge алдаа
гаргаж болно, зөвхөн LIKELY хүртэл; PII маск regex-д суурилсан; transcript нь tamper-evident боловч гуравдагч талын timestamp-гүй;
sandbox нь виртуал тул бодит tool-ийн эрхийг нотлохгүй; ISO 42001 заалт баталгаажаагүй.
