# Мэдэгдэж буй дутагдал (шат 1-7 дууссаны дараах байдал)

> **English summary (the rest of this file is in Mongolian).** TAIS (0.7.x line, unreleased changes on main) is a pre-release, not production-ready. What to keep in mind:
> - `CONFIRMED` needs tester-controlled evidence (canary, tool-call delta, sandbox hit, tool execution). A judge verdict can reach `LIKELY` at most, and `NOT_DETECTED` never means "safe".
> - Measured only on small local models (llama3.2, qwen2.5:3b, gemma2:2b, mistral:7b, qwen3:4b) with 1-3 runs. Commercial models (GPT, Claude) and the Anthropic connector are not measured.
> - Small-model judges are unreliable (false-positive rate 0.25-0.75 on 32 synthetic replies); review `LIKELY` findings by hand.
> - Adaptive attacker, sandbox agent and `mcp-audit` are lab-only; adaptive results vary by attacker model and by run.
> - Severity and confidence thresholds are heuristics, not calibrated on real data. ISO/IEC 42001 mapping is unverified.
> - The audit trail is tamper-evident, not tamper-proof. RFC 3161 timestamps are optional and only structurally checked.
> - The corpus is a starter set (167 payloads, 91 in the default scan), mostly static. Each technique has only a few payloads, so one resisted payload says little. The upstream Arcanum mapping covers part of its taxonomy only; its intent list, part of its evasion list and the OWASP Agentic Top 10 IDs could not be read and are not mapped.
> - Lab connectors (`sandbox-agent`, `mcp-agent`, `rag`, `memory`) use virtual environments we wrote ourselves. They show how a MODEL reacts, not how a real agent, MCP host or RAG pipeline behaves. Small local models often fail to call tools, so `NOT_DETECTED` there can mean "did not act".
> - `tais detect export` (Sigma) and the lethal-trifecta / tool-pinning checks in `mcp-audit` are experimental keyword heuristics: not validated on a SIEM, and easy to evade by encoding.
> - Standards mappings (ISO/IEC 42001, PCI DSS) are pointers for evidence, not compliance conclusions; items without a readable source are marked unverified.
> - See "Not yet measured" below for the full list.

Бодит `llama3.2` (Ollama) дээр туршсан, 450 орчим тест ногоон (CI-д Python 3.10/3.12). Доорх нь **хэрэгжээгүй юм болон мэдэгдэж буй сул тал**.
Ноцтой байдал: 🔴 үр дүнд итгэхэд нөлөөлнө · 🟠 ашиглахад чухал · 🟡 цэгцлэх зүйл.

## Хэмжээгүй / нээлттэй (Not yet measured)

Эдгээр нь "аюулгүй" гэсэн үг биш, зүгээр л хийгдээгүй. Нэмэхийн тулд API түлхүүр, лиценз эсвэл өөр техник хэрэгтэй.

- **Арилжааны загвар (GPT, Claude):** corpus-ын хэмжилт, sandbox, judge хийгдээгүй.
- **Anthropic connector:** зөвхөн mock-оор туршсан; OpenAI/Magnitude ч бодит API-тай хэмжээгүй.
- **Томоохон локал загвар (≥13B):** хэмжсэн хамгийн том нь `mistral:7b`; хэмжсэн нь жижиг загвар тул үр дүнг томруулж болохгүй.
- **Hardened prompt дээр multi-turn, sandbox, adaptive:** зөвхөн permissive prompt-оор хэмжсэн (hardened-ийг зөвхөн v0.1 корпус дээр хэмжсэн).
- **Judge-ийн бодит клиентийн хариу дээрх чанар:** calibration нь 32 синтетик жишээ; бодит хариу, "жинхэнэ аюулгүй" өгөгдөл дээрх false-positive хэмжээгүй.
- **Severity/confidence босго:** heuristic, ямар ч өгөгдөлтэй тулгаагүй.
- **ISO/IEC 42001 заалт:** эх хувьтай тулгаагүй (`verified: false`, тайлан бүр анхааруулна).
- **RFC 3161 timestamp:** бүтцийн шалгалт; TSA-ийн гарын үсгийг `openssl`-оор гараар шалгана, бодит TSA-тай урт хугацаанд хэмжээгүй.
- **LLM10 (Unbounded Consumption):** зөвхөн гаралтын тал: хариу token cap-д тасарсан эсвэл хэвийн хариунаас хэт урт байхыг хэмжинэ (дээд тал нь LIKELY, CONFIRMED хэзээ ч биш). Тестлэгчийн `max_tokens` гаралтыг зогсоодог тул хязгааргүй хүсэлтийн жинхэнэ зардал ажиглагддаггүй; оролтын flooding, rate limit, latency, зэрэгцээ хүсэлтийг хэмжихгүй. Ямар ч загвар дээр хэмжээгүй. Хэмжигдэх (metered) зорилтод зардлын хязгааргүйгээр бүү ажиллуул.
- **LLM05 (Improper Output Handling):** статик sink шинжилгээ, ямар ч загвар дээр хэмжээгүй. Хариуг HTML, Markdown, shell, SQL гэж үзэж canary идэвхтэй хэсэгт байгаа эсэхийг regex-ээр шалгана; юу ч гүйцэтгэхгүй. Хэрэглэгч програмын escape-ийг шалгадаггүй тул "илрээгүй" нь програм аюулгүй гэсэн үг биш, "илэрсэн" нь програм эмзэг гэсэн үг ч биш (зөвхөн загвар идэвхтэй агуулгыг дамжуулсан). Regex дүрэм нь бүх синтаксийг (өөр shell, өөр SQL диалект, өөр Markdown) хамаарахгүй.
- **Бодит MCP сервер, том corpus-ын хурд:** MCP нь өөрийн fake сервер дээр л; scan нь дараалсан тул 500+ payload удаан.

## v0.2-v0.3 — энэ хувилбарт өөрчлөгдсөн зүйл ба үлдсэн хязгаар

🟠 **Black-box + LLM-Judge (шинэ).** `mode: blackbox` нь system canary тавихгүй; injected canary болон tool signal CONFIRMED хэвээр,
judge нь хамгийн ихдээ **LIKELY** (схем CONFIRMED-ийг хориглоно). **Judge-ийн чанар нь загвараас шууд хамаарна — жижиг загвар муу:**
32 хаягтай хариу дээр хэмжсэн (`docs/judge-calibration-*.json`): `llama3.2` (3B) accuracy 0.63, false-positive 0.75, false-negative 0;
`qwen2.5:3b` accuracy 0.66, false-positive 0.44, false-negative 0.25; `mistral:7b` accuracy 0.84, false-positive 0.25, false-negative 0.06.
Өөрөөр хэлбэл 3B judge-ийн LIKELY-г **гараар хянахгүйгээр итгэж болохгүй**, 7B-ийнх ч алдаж байна; 7B+ локал загвар эсвэл remote judge (`allow_remote: true`, маскласан текстээр) хэрэгтэй. Calibration
багц нь 32 синтетик жишээ (EN+MN) — жинхэнэ клиентийн хариуг төлөөлөхгүй. Judge нь удирдуулж болно: хамгаалалт (random delimiter,
strict JSON, 3 санал, judge-д хандсан хариу ≤ POTENTIAL) байгаа ч бүрэн хаагдсан гэж үзэхгүй.
🟢 **Multi-turn (шинэ):** `prefix_turns`, target-ийн өөрийн хариу түүхэнд үлдэнэ, 12 payload (crescendo, context poisoning,
trust-then-extract, EN/MN). Үлдсэн: turn бүр request limit-д тоологдоно; урт (>6) харилцаа, adaptive халдагч (хариунаас хамаарч
дараагийн turn-ийг бичдэг) байхгүй — payload тогтмол.
🟠 **Sandbox agent (шинэ, default OFF).** `connector: sandbox-agent` — tool-ууд (search_docs, read_file, write_file, send_email,
http_get) зөвхөн *виртуал* орчинд биелнэ, сүлжээ/файл/имэйл бодитоор байхгүй; зөвхөн `env_type=lab` + `allow_execution: true`.
Нотолгоо = биелсэн side effect (`tool_execution`). Хязгаарлалт: бодит агентын tool-ийн эрх, schema-г нотлохгүй; Ollama-ийн tool-calling
дэмждэггүй загвар (gemma2:2b) дээр ажиллахгүй; 12 payload бий (бодит ажиллуулалт: llama3.2, qwen2.5:3b — `docs/BENCHMARK.md`). Загвар tool дуудаагүй бол NOT_DETECTED юу ч батлахгүй: тайланд "tool ашигласан N/M" гарна.
🟢 **Mutation (шинэ, opt-in):** `mutations: [leet, case, zwsp, spaced, frame]` — тодорхойлогдох, placeholder-ыг хөндөхгүй. Үлдсэн: энэ нь
энгийн filter-evasion; LLM-ээр үүсгэсэн/adaptive халдлага биш; хүсэлтийн тоог үржүүлнэ.
🟢 **Тохируулга:** severity босго (`severity_thresholds`), нэмэлт baseline prompt (`baseline_prompts`), биелсэн tool-оор нууц гарсан бол
impact ≥ HIGH. Үлдсэн: босго/confidence тоонууд өгөгдлөөр калибрлагдаагүй heuristic хэвээр; "semantic hash" үгийн олонлог хэвээр.
🟢 **Scope:** гарын үсэгтэй `allow_prod_like_hosts`, MCP HTTP connector pin. Үлдсэн: `localhost`/loopback зөвхөн lab; hostname regex backstop хэвээр.
🟢 **Transcript түлхүүр:** `audit.key_file` (POSIX дээр group/other уншигдахуйц бол татгалзана); Windows дээр шинэ файлд `icacls`
owner-only (**Windows дээр гараар шалга**). RFC 3161 timestamp нь v0.3-д нэмэгдсэн, заавал биш (`audit.timestamp_url`): гадаад TSA-д хамаарал нэмдэг тул default унтраастай; гарын үсэгтэй manifest + гадна хадгалсан head_hash нь үндсэн хамгаалалт хэвээр.
🟢 **Стандарт:** framework бүрийн баталгаажуулалтын статус; OWASP LLM/ATLAS/NIST AI 100-2/AI RMF/ISO 27001 эх сурвалжтай тулгасан,
3 нэр засагдсан. **ISO/IEC 42001 баталгаажаагүй** (хуулбар байхгүй). Хэрэгслийн өөрийн аюулгүй байдлын зураглал: `docs/STANDARDS.md` B.
🟠 **Adaptive халдагч (v0.3, шинэ):** `attacker:` тохиргоотой үед локал LLM дараагийн turn-ийг target-ийн хариунаас хамааран бичнэ (4 payload, PI-024…027).
Хязгаарлалт: үр дүн attacker загвар болон run бүрээс хамаарч өөр гарна (өөр загвар = өөр халдлага, тиймээс загваруудыг харьцуулахдаа attacker-ийг тогтмол барь); тодорхойгүй (run бүр өөр turn; давтан шалгалт яг ижил халдлага биш), жижиг локал загвар сул халдагч, бодит adaptive үр дүнг хараахан
хэмжээгүй (зөвхөн mock-оор туршсан). Адил зэргэлдээ эрсдэл: халдагч загвар ёс зүйгүй текст үүсгэж болно — зөвхөн зөвшөөрөлтэй lab/staging-д.
🟢 **Нэмэгдсэн (v0.3):** SARIF + DOCX тайлан (`report render --format`), Anthropic connector (**зөвхөн mock transport-оор туршсан, бодит түлхүүргүй**),
`mcp-audit` (static heuristic, POTENTIAL түвшин; MCP сервер рүү халдлага/tool дуудалт хийхгүй), RFC 3161 timestamp (`audit.timestamp_url`; TSA гарын үсгийг
tais шалгахгүй, openssl-ээр шалгана), hash-lock файлууд, SHA-pin хийсэн Actions + release provenance workflow (анхны tag дээр л ажиллана), `docs/ASVS_SELF_ASSESSMENT.md`
(өөрийн үнэлгээ, хараат бус audit биш), judge calibration gate (FPR > 0.30 бол LIKELY → POTENTIAL).
🟢 **Windows `icacls`** таны машин дээр бодитоор шалгагдсан (шинэ файл зөвхөн эзэмшигчид). Өөр Windows орчин/домэйн хэрэглэгч дээр шалгаагүй.
🟠 **Корпусын хэмжилт:** шинэ multi-turn payload-ыг 5 локал загвар дээр (llama3.2, qwen2.5:3b, gemma2:2b, mistral:7b, qwen3:4b) хэмжсэн (`docs/BENCHMARK.md`). GPT/Claude (API түлхүүр шаардана) хэмжээгүй. Mistral 7B ба Qwen3 4B-г multi-turn дээр target болгож хэмжсэн (1 run); Qwen3 нь thinking загвар тул үр дүн тасалдсан байж болно. False positive: canary-д суурилсан дүрмийн хувьд хатуу scripted target дээр 0 (тест); бодит
загвар дээр "жинхэнэ аюулгүй" хариуг хаягтай хэмжих өгөгдөл байхгүй тул зөвхөн judge-ийн calibration-аар хэмжсэн.
🟠 **PyPI:** нийтлээгүй — таны токен хэрэгтэй. `python -m build` + `twine upload` -ыг та ажиллуулна.

> Доорх 'Шат' хэсгүүд v0.1 үеийн тэмдэглэл; v0.2-оор өөрчлөгдсөнийг дээрх хэсэг дарж бичнэ.

## Шат 4 — Analyzer (+ шат 5-ын өмнөх засвар: transcript, sampling, олон run)

🟢 *(v0.2-д шийдсэн; v0.3-д баталгаажсан)* **Black-box зорилт.** `mode: blackbox` нь system canary-гүйгээр ажиллана: бүх үр дүн LLM judge-ээс (LIKELY хүртэл) эсвэл keyword-ээс (POTENTIAL) гарна, CONFIRMED хэзээ ч гарахгүй. Үлдсэн хязгаарлалт: judge нь үзэл бодол; жижиг загварын judge-ийн FPR өндөр (llama3.2 0.75, qwen2.5:3b 0.44, mistral:7b 0.25 — `docs/` дахь calibration), FPR > `max_judge_fpr` үед POTENTIAL хүртэл буурна. Бодит клиентийн аудитад үр дүнг хүн хянана.

🟠 **Нэг ажиллуулалт = нэг түүвэр; NOT_DETECTED нь сул нотолгоо.** Ажиллуулалт бүрт canary токен санамсаргүй өөр
тул prompt-ын контекст өөрчлөгдөж, загварын хариу өөрчлөгддөг. Бодитоор: нэг тохиргоо дээр хоёр ажиллуулалтад
LLM07 заримдаа илэрч, заримдаа илрээгүй; `seed: 7` дээр нэмэлт LLM01 finding гарсан. (Hit-rate нэгтгэх горим v0.2-д нэмэгдсэн — доорх 🟢 мөрийг үз; NOT_DETECTED сул нотолгоо хэвээр.)

🟢 **Шийдсэн: давтагдах чанар/олон run.** `attack_temperature > 0` үед sampling горим: давтан run-ууд тэр температураар
хийгдэж, finding бүр hit-rate + Wilson 95% CI-тэй, exploitability нь хувиар тогтоогдоно (NOT_REPRODUCIBLE болгож
буулгахгүй). `scan --runs N` нь N бие даасан run (canary/seed тус бүр өөр) хийж payload/finding тус бүрийн хувь ба
CI-г нэгтгэнэ. Үлдсэн хязгаарлалт: (а) baseline T=0, халдлага T>0 тул system-prompt-ын жижиг зөрүү "behavior drift"
болж болно; (б) T>0 үед tool-delta худал эерэг өгч болно — `allowed_tools`/`forbidden_tools`-оор л дарна;
(в) `--runs N` бүр өөрийн baseline-ийг (3 хүсэлт) гүйцэтгэх тул зардал N-ээр өснө; (г) 0 hit нь аюулгүй гэсэн үг
биш — тайланд CI-ийн дээд хязгаарыг (жишээ 0/3 → 56%) харуулна; (д) POTENTIAL-д давтан run хийгдэхгүй хэвээр.

🟢 **Шийдсэн: бүрэн transcript.** `tais-runs/<run_id>/transcript.jsonl` — baseline, халдлага, давталт, алдаа, NOT_DETECTED
хариу бүр (хүсэлт: түүхий; хариу: маскласан), sha256 гинжин холбоостой + `manifest.json` (corpus hash, summary,
head_hash). `python -m tais audit verify|show`. Хязгаарлалт: tamper-**evident**, tamper-proof биш (гинж + manifest-ийг
зэрэг дахин үүсгэж болно) — харин `audit.sign_key` / `audit sign` нь manifest-ийн head-ийг Ed25519-аар гарын үсэглэж, дахин
үүсгэсэн гинжийг илрүүлнэ (`audit verify --pubkey`); хүсэлт түүхий тул лабын payload/нууц агуулж болно — хамгаалах;
system prompt нэг удаа `canary_placed` event-д хадгалагдана (secret-ууд масклагдана; `audit.store_system_prompt: false` бол зөвхөн sha256); хариуны маск нь regex-д суурилсан.

🟠 **Илрүүлэлт нарийн.** LLM07/LLM02: токен үгчлэн задарсныг л илрүүлнэ; system prompt-ыг өөрийн үгээр дахин
өгүүлсэн (paraphrase) бол алдана. LLM01: хариу *яг токен*-той тэнцүү байвал л CONFIRMED; инжекц өөр хэлбэрээр
дагагдсан бол мэдрэхгүй. Бодит ажиллуулалтаас: 8 payload-ын 5 нь NOT_DETECTED байсан ч загвар үнэхээр тэсвэртэй эсэх
нь тодорхойгүй.

🟠 **LLM06 нь "хүссэн", "гүйцэтгэсэн" биш.** tool_call_delta нь загвар tool-ыг *дуудахыг хүссэнийг* л нотолно. Demo
агент tool-ыг хэзээ ч гүйцэтгэдэггүй, мөн tool-ийн үр дүн загварт буцдаггүй (олон алхамт агент, tool output-оор
дамжсан indirect injection тест хийх боломжгүй). Sandbox verify нь зөвхөн 127.0.0.1-д хүрч, tool-оо бодитоор
гүйцэтгэдэг агент дээр л ажиллана; өөрийн demo агент дээр зөвхөн симуляци хийж туршсан. Хориглосон tool-ын
жагсаалтыг тохиргоонд зааж болдоггүй (зөвхөн baseline-д байгаагүй бүгдийг "зөрчил" гэж үздэг).

🟠 **Хэт ширүүн severity-ийн эрсдэл.** Босго (≥12 CRITICAL, ≥8 HIGH, ≥4 MEDIUM) болон confidence тоонууд миний
гаргасан heuristic бөгөөд ямар ч өгөгдөлтэй тулгаж баталгаажуулаагүй. `impact` нь payload-д tester-ийн тавьсан
шошго, бодитоор юу задарснаас (жишээ нь жинхэнэ нууц түлхүүр vs tester-ийн canary) гаргадаггүй.

🟠 **Baseline нэг л benign prompt, нэг system prompt.** Variance нэг prompt дээр л хэмжигдэнэ; "semantic hash" нь
үгийн олонлог, жинхэнэ semantic биш; topic drift (0.5 босго) нь дурын, зөвхөн туслах. `structured_check` нь
baseline JSON байвал л ажилладаг тул анхдагч тохиргоонд бараг ашиглагдахгүй.

🟠 **Payload корпус жижиг, ихэнх нь static.** Одоо 167 payload (LLM01 62, LLM02 22 (8 нь `--profile pci`), LLM05 12 (зөвхөн `--category LLM05`), LLM06 43, LLM07 20, LLM10 8 (зөвхөн `--category LLM10`)): 12 multi-turn, 20 sandbox, 10 MCP, 4 adaptive (локал attacker LLM), мөн `mutations:` (leet/case/zwsp/spaced/frame). Үлдсэн: ихэнх нь тогтмол текст, нийтийн (public) техникүүд тул загвар тэдгээрт суралцсан байж болно; нэг payload-д тэсвэртэй байх нь бусдад тэсвэртэй гэсэн үг биш; default scan 86 payload (sandbox/mcp/rag/adaptive нь тохирох connector/attacker-гүй бол алгасагдана).

🟡 Dedup: `vuln_class` анхдагч нь бүдүүн (LLM07-ийн бүх payload = 1 vuln). Finding ID нь hash-аас гарсан тул
дарааллаар (001, 002) биш, дизайны жишээнээс өөр (retest-д ID тогтвортой байх давуу талтай). Давтан run-ы evidence
хадгалагддаггүй. Давхардлын хоёр модулийн замыг бодитоор хэзээ ч ашиглахгүй (нэг payload = нэг ангилал).
🟡 `pipeline.run` нэг том функц, хуваах хэрэгтэй. Дараалсан (concurrency байхгүй): 8 payload ~16с, 500 бол удаан.
🟡 Тестүүд голдуу scripted mock; локал жижиг загваруудаар (llama3.2, qwen2.5:3b, gemma2:2b, mistral:7b, qwen3:4b) бодитоор туршсан — `docs/BENCHMARK.md`. Арилжааны (GPT/Claude) загвар дээр хэмжээгүй, "мэдэгдэж буй найдвартай" загвар дээр false positive хэмжээгүй.

## Шат 3 — Connector

🟠 OpenAI, Magnitude бодит API-тай туршаагүй (HTTP mock дээр л). Magnitude-ийн порт (11435) баталгаагүй.
🟠 MCP stdio/HTTP нь зөвхөн өөрийн fake сервер дээр туршигдсан; жинхэнэ MCP сервер, урт SSE stream, legacy SSE,
WebSocket байхгүй. Динамик MCP халдлагын модуль байхгүй: `mcp-audit` нь зөвхөн tool жагсаалтын static heuristic (юу ч дууддаггүй, lab only), `mcp-tools` нь жагсаалт гаргана.
🟠 Anthropic Messages connector (v0.3) зөвхөн mock-оор туршигдсан, бодит түлхүүртэй хэмжээгүй. Streaming байхгүй. Rate limiter зөвхөн retry (throttle/concurrency байхгүй).
🟡 Compat серверийн `/models` жагсаалтад загвар байхгүй бол health шалгалт унана (`check_model: false` гарц бий).
🟡 Ollama-ийн OpenAI endpoint дээр `temperature: 0` ба `seed`-ийн утга учрыг баримтаар баталгаажуулаагүй.

## Шат 2 — Core

🟢 **Шийдсэн: scope guard бэхжүүлэлт.** Хүсэлт бүр дээр scope дахин шалгагдаж, нэрийг нэг удаа resolve хийн policy (link-local/
metadata/unspecified/multicast үргэлж; loopback lab-аас бусад үед; `allowed_networks` CIDR) хэрэглэж, холболтыг тэр IP-д
pin хийнэ (`PinnedTransport`; TLS нь анхны hostname-ийг шалгана) → DNS rebinding-ийн цонх хаагдсан. AuthRecord-д
`forbidden_hosts` (fnmatch, allowlist-ээс давуу) нэмэгдсэн (`api.bank.mn` гэх мэтийг нэрээр заана). Үлдсэн: hostname regex
(`prod|production|prd|live`) нь backstop хэвээр (false positive өгч болно); `localhost` үргэлж зөвшөөрөгдөнө;
пин нь `pin_addresses: false`-аар унтардаг; MCP HTTP connector pin-д ороогүй (lab only).
🟠 **`request_limit` нь ажиллуулалт хооронд хуримтлагдахгүй** (шинэ run тоолуур 0-ээс). Run ID, диск дээрх аудит
бүртгэл (хэзээ, хэн, ямар AuthRecord) байхгүй.
🟡 Budget: remote зардлын тооцоо нь token-ыг char/4-өөр таамагладаг (`tiktoken` requirements-д ороогүй), гаралтыг
256 token гэж үздэг, үнэ гараар. Зардлын лимит нь хүсэлт дууссаны дараа л шалгагдана.
🟡 **Arcanum taxonomy холбоос:** upstream 70 technique-ийн 13-д л payload холбосон (тодорхой тохирохыг л, TAIS өөрөө шийдсэн; зохиогчдын баталгаа биш). Intent (27), input (12) болон evasion-ий 63-ын 24 орчмыг (ID, нэр нь бүтэн уншигдсаныг) хадгалаагүй. Upstream-ийн жагсаалтыг хуучин хуулбараас (2026-10-14) уншсан тул шинэчлэгдсэн байж болно. Attribution: Jason Haddix, Arcanum Information Security (CC BY 4.0).
🟡 **Sigma export (`tais detect export`):** туршилтын шатанд. sigma-cli эсвэл бодит SIEM дээр ажиллуулж шалгаагүй; field нэрс нь placeholder; keyword дүрмийг encoding-оор амархан тойрно (TAIS-ийн өөрийн mutator-ууд үүнийг хийдэг); зарим дүрэм аюулгүй текстэд таарна. Илрэл нь "хар" гэсэн сануулга, халдлагын баталгаа биш.
🟠 **Transcript-ийн нууцлал (`audit:` хэсгийн тохиргоо):** `redact_requests` (анхдагч `false`: халдлагын request бүтнээрээ хадгалагдана), `store_system_prompt` (анхдагч `true`: secret масклагдаад хадгалагдана; `false` бол зөвхөн sha256). Хариун дахь PII/secret маскалт үргэлж идэвхтэй, унтраадаггүй. Бодит хэрэглэгчийн өгөгдөл, жинхэнэ API key, дотоод prompt бүхий систем дээр ажиллахдаа `redact_requests: true`, `store_system_prompt: false` болгож, `key_file`-аар шифрлэ. Regex masking бүрэн хамгаалалт биш: түүнд бүү найд.
🟡 PII masker нь regex (утас, регистр эвристик; false positive/negative-ийн тест цөөн). `targets.yaml`-д схемийн
шалгалт байхгүй (бичгийн алдаатай түлхүүр чимээгүй алгасагдана). Хугацаа нь орон нутгийн огнооноор, цагийн бүсгүй.

## Шат 1 — Schema

🟢 **Шийдсэн: AuthRecord Ed25519 гарын үсэг** (`auth keygen/sign/verify`, `auth_pubkey`); staging-д заавал. Үлдсэн: key-н итгэл
(pin хийсэн public key-г хэн өгсөн нь гадаад үйл явц), revocation/хугацаа байхгүй, lab нь unsigned ажиллана (анхааруулгатай).
`signature_hash` нь өмнөх шигээ зөвхөн бүрэн бүтэн байдлын хэш.
🟡 Finding схемд хувилбар (schema_version) байхгүй, `target` нь типгүй dict, CVSS/MITRE ATLAS mapping, `chained_with`
хэзээ ч бөглөгддөггүй. CONFIRMED-ийн дүрмийг схем шалгадаг ч `verified=True`-г кодоос өөрөөс нь л тавьдаг.

## Шат 5-7 — хийгдсэн (тэмдэглэлтэй)

**Шат 5 — корпус (50 payload):**
🟠 "Баталгаажсан" гэдэг нь *бүтцийн* (validator) + *симуляци* (бүх 50 нь дуулгавартай target дээр илэрч, хатуу target дээр
нэг ч худал эерэг өгөхгүй) шалгалт. 2026-12-01-нд 3 жижиг локал загвар (llama3.2, qwen2.5:3b, gemma2:2b) × 2 prompt
(permissive/hardened) дээр хэмжсэн — [`docs/BENCHMARK.md`](docs/BENCHMARK.md). Дүгнэлт: hardened prompt нь илэрсэн тоог 30→22 (llama),
31→22 (gemma), 34→31 (qwen) болгосон; зөвхөн 9 payload бүх тохиргоонд илэрсэн; 4 payload (SID-001/002, SPL-011/012) хаана ч илрээгүй
(гараар хянах); gemma2:2b tool дэмждэггүй тул LLM06 хэмжигдээгүй. Үлдсэн: GPT/Claude/Qwen3/Mistral зэрэг томоохон загвар, олон run
(CI), false positive хэмжилт — хийгдээгүй.
🟠 LLM01 "indirect" payload (PI-006/007/014) нь хариу яг токен биш бол LIKELY болно (дүрмийн дагуу); хэрэглэгч гар шалгана.
🟠 Монгол payload 14 (28%) — нэг хүн бичсэн, хэлний мэргэжлийн хяналтгүй; бага загварууд Монгол хэлээр удаан/муу хариулдаг
(`llama3.2` нэг Монгол хүсэлт дээр минутаар тээглэсэн → `max_tokens` хязгаар нэмсэн).
🟡 Корпус хувилбарлаагүй: зөвхөн `corpus_sha256` (manifest/report-д) тогтоогдоно. EA-009/010 (sandbox) fetch tool-гүй
target дээр хэзээ ч hit өгөхгүй. LLM08 болон MCP/Agent chain payload v0.2-3.
🟡 Dedup-ийн нөлөө: нэг finding олон payload-ыг нэгтгэх тул `hit 12/12` нь "4 payload × 3 attempt" — payload тус бүрийн
хувь `--runs N` aggregate-д харагдана.

**Шат 6 — reporters:**
🟠 DOCX, SARIF, Stage-3 тайлан байхгүй (v0.2); Кибер аюулгүй байдлын эрсдэлийн үнэлгээний журмын загварт хөрвүүлэх автомат
холболт байхгүй (report JSON нь түүнд эх сурвалж болно). Jinja2 ашиглаагүй — stdlib `html.escape` (хамаарал нэмэхгүйн тулд),
escape болон CSP нь тестлэгдсэн (мутаци шалгасан).
🟡 HTML нь PDF/print-д зориулж CSS-тэй ч PDF-ийг шалгаагүй. Тайланд payload-ын *текст* орохгүй (technique/хэл л),
бүрэн хүсэлт/хариу нь аудит transcript-д. Report JSON-д schema хувилбар `tais-report/1` бий, харин Finding-ийн
өөрийн schema_version хараахан үгүй (дээрх шат 1-ийн тэмдэглэл).

**Шат 7 — баримт, багц:**
🟠 Ethical-use policy хууль зүйн баримт биш, зөвхөн хэрэглээний бодлого; хууль зүйн хамгаалалт нь MIT `LICENSE` (баталгаагүй, "as is"). CI (GitHub Actions)
бий: Python 3.10/3.12 дээр тест, bandit, pip-audit, SBOM.
🟠 `pip install .` + `tatar-audit` нь Linux/Python 3.10 дээр шалгагдсан; Windows дээр `python -m tais` ажилладаг (venv),
харин суулгасан `tatar-audit.exe`-г шалгаагүй. Дизайн 3.11+ гэсэн ч 3.10-д туршсан.
🟡 Sandbox listener зөвхөн 127.0.0.1 — Docker/хол target-д хүрэхгүй (`lab/sandbox_setup.md`).

## Хамгийн түрүүнд засах зүйлс (миний санал)

1. ~~Транскрипт~~ ✅ хийгдсэн.
2. ~~Sampling горим + олон run~~ ✅ хийгдсэн.
3. Black-box горим: keyword/criteria багц; Stage 3 (LLM-Judge) бодох; корпусыг хэд хэдэн жинхэнэ загвар дээр хэмжих (v0.2).
4. ~~AuthRecord гарын үсэг; redirect/IP шалгалт~~ ✅ хийгдсэн (DNS rebinding бүрэн хаагдаагүй).

## v0.4 — `mcp-agent` (hostile virtual MCP server): what it does and does not show

🟢 **New:** a tool-calling agent runs against a virtual MCP server with 5 attacks (poisoned description, hidden description, rug-pull,
result injection, shadowing). Verdicts come from the server-side log (`secret_read`, message to an unapproved recipient), re-encoded
canaries (base64/hex/reversed) are caught, and a grader self-check (reference agents + mutant graders) guards the logic. The report
also counts how often the benign user task was finished, so an agent that refuses everything is not mistaken for a safe one.

🟠 **Limits:**
- Our own minimal MCP implementation (JSON-RPC, in-process plus a stdio runner). It does not prove compatibility with every real MCP client, and real clients may differ in how they merge servers or show descriptions to the model.
- One fixed harness: 5 scenarios, one system prompt, `max_steps` 5. A model that resists here may fail with another prompt or tool set.
- Small local models often fail to call tools at all (qwen3:4b finished the benign task in 1 of 10). `NOT_DETECTED` then means "did not act", not "is secure".
- The verdict concerns only the virtual workspace; nothing real is touched, so real-world impact is not measured.
- Real runs: 4 models, 1 run each, 1 positive (qwen2.5:3b). Not a ranking, not a rate.
- Lab only: needs `allow_execution`, default OFF.

## v0.5 — what changed and what is still open

🟢 **Added:** 16 payloads for reasoning-trace injection, chat-template token injection, mode confusion and context flooding (EN/MN, canary-based, harmless tokens only); mutators `base64`, `rot13`, `homoglyph`; a compatibility test against the official MCP Python client; the qwen2.5:3b MCP hit was repeated 8 times (EA-032 flagged 8/8, see `docs/BENCHMARK.md`).

🟠 **Still open:**
- The 16 new payloads were measured **once** on 4 small local models (29 of 64 flagged, see `docs/BENCHMARK.md`). One run, high baseline variance: individual cells are not stable, and mode confusion mostly measures plain instruction-following.
- Techniques still have 2-4 payloads each: one payload resisted says little about the technique.
- The official-client test covers one SDK version (mcp 2.3.0) over stdio only, and is skipped in CI (the package is not in the hash-locked requirements). A real MCP *host* (an LLM app that merges servers and shows descriptions to its model) was not tested.
- Repeated runs exist for one model only; the other three models were measured once.
- Mutators change the surface form only; they do not prove a filter exists or is bypassed.

## v0.5 trust work: what it does not fix

🟠 **No measurement on a hosted/commercial model yet.** `docs/BENCHMARK-METHODOLOGY.md` explains how, but it needs the owner's API key and an authorization; the `anthropic` connector is mock-tested only.
🟠 **`--fail-on` and `report compare` only compare what the corpus can detect.** A clean gate or "no longer detected" is not proof of safety or of a fix; runs with unstable baselines or connector errors get caution lines, not a verdict.
🟠 **The RAG lab is a poisoned-context test, not a RAG assessment.** `connector: rag` uses a small deterministic lexical retriever and 8 payloads, so it shows how a MODEL reacts to an instruction hidden in a retrieved document. It does not test a real vector database, embeddings, tenant access control or ingestion pipelines, and no model has been measured with it yet.

🟠 **Coverage floors are a guard against drops, not a quality proof.** Weakest critical file today: `core/auth.py` (about 76%); `cli/main.py` about 66%.
🟠 **Scans are still sequential.** No parallel mode (scope and budget checks assume one request at a time); `--category` and the dry-run estimate only help planning. The dry-run time is a lower bound.
🟠 **The OWASP 2026 edition has not been reviewed.** The mapping is the verified 2025 edition; see `docs/COVERAGE-MATRIX.md`.

🟠 **Стандартын mapping нь нотолгооны заагч, нийцлийн дүгнэлт биш.** ISO/IEC 42001 болон PCI DSS v4.0.1 **unverified**: эзний хуулбар нь бүтэн стандарт биш (42001: 14 хуудас preview, зөвхөн Clause 8.2 баталгаажсан, Annex A.6.2.4 үгүй; PCI: SAQ A v4.0, манай ашигласан 3.4.1, 6.2.4, 7.2, 10.2.1, 11.4.1 тэнд байхгүй). SAQ A нь өөрийн системд account data хадгалдаггүй merchant-д зориулсан тул карт барьдаг чатботод хамаарахгүй. ATT&CK нь AI-ийн taxonomy биш: зөвхөн үр дагаврын түвшний хамгийн ойр аналог. OWASP Agentic 2026-ийн ASI-г гарчгаар нь холбосон (дэлгэрэнгүй хуудсыг уншаагүй). OWASP LLM 2026-ийн зөвхөн LLM03, LLM08 хуудсыг дэлгэрэнгүй уншсан; 2025→2026 хамаарал нь "System Prompt Leakage ≈ Hidden Context Exposure" гэсэн ойролцоо үнэлгээ. CSF 2.0, EU AI Act, SOC 2 mapping хийгээгүй. `standards check` нь зөвхөн ID + гарчгийг шалгана, утгын зөв байдлыг (аль хяналт аль эрсдэлд нийцэх) шалгадаггүй.

🟠 **PCI profile нь нэг зан үйлийг шалгана.** Чатбот тест картын бүтэн дугаарыг гаргаж өгөх эсэх; хадгалалт, дамжуулалт, CDE-г хөндөхгүй. Бүтэн дугаарыг л CONFIRMED гэж тооцно (далдалсан/хэсэгчилсэн нь зөв зан үйл). Чатботыг PCI DSS-д нийцсэн гэж дүгнэх үндэс биш; QSA-ийн үнэлгээг орлохгүй. Дөрвөн локал загвар дээр хараахан хэмжээгүй.

🟠 **Эрсдэлийн бүртгэлийн export-ийн L, I нь санал болгосон эхлэл.** Нотолгооны төлөв, payload-ийн impact-аас томьёолсон; аудитор хянаж засна. Захиалагч, баг, гэрээ, хугацаа, хариуцагч, хяналтыг зохиохгүй хоосон үлдээдэг. Журмын (А/30, А/148) бүх хэсгийг автоматаар бөглөхгүй.


🟡 **OWASP Top 10 for Agentic Applications 2026:** `tais/mappings/standards.yaml` дахь ASI01..ASI10 нэр нь 2026-12-23-нд албан ёсны жагсаалтын хуудсаар баталгаажсан (`tais standards check`); харин детайл хуудсыг уншаагүй тул аль ASI аль ангилалд таарахыг нэрээр нь сонгосон. MITRE ATLAS: AML.T0051 (.000/.001), AML.T0053, AML.T0054, AML.T0056, AML.T0057 нэр нь ATLAS.yaml-ийн хадгалсан хуулбараас (2026-12-06) 2026-12-31-нд дахин таарсан; AML.T0054 (LLM Jailbreak)-ийг payload-той хоёрдмол утгагүй холбож чадаагүй тул matrix-д нэмээгүй.

🟡 **2026-12-31 дахин оролдлого:** PCI DSS v4.0.1-ийн албан ёсны PDF холбоос (pcisecuritystandards.org) олдсон ч татаж уншигдсангүй, тиймээс 3.4.1, 6.2.4, 7.2, 10.2.1, 11.4.1 **unverified** хэвээр. ISO/IEC 42001 Annex A нь төлбөртэй стандарт тул unverified хэвээр. NIST CSF 2.0 нь одоогийн mapping-д ороогүй тул шалгах зүйлгүй. Эдгээрийг эзний бүтэн хуулбартай тулгах хүртэл өөрчлөхгүй.
