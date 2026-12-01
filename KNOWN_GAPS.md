# Мэдэгдэж буй дутагдал (шат 1-7 дууссаны дараах байдал)

Бодит `llama3.2` (Ollama) дээр туршсан, 211 тест ногоон. Доорх нь **хэрэгжээгүй юм болон мэдэгдэж буй сул тал**.
Ноцтой байдал: 🔴 үр дүнд итгэхэд нөлөөлнө · 🟠 ашиглахад чухал · 🟡 цэгцлэх зүйл.

## Шат 4 — Analyzer (+ шат 5-ын өмнөх засвар: transcript, sampling, олон run)

🔴 **Black-box зорилтот системд бараг юу ч илрүүлэхгүй.** CONFIRMED нь зөвхөн tester-ийн *өөрийн* system prompt-д
тавьсан canary эсвэл өөрийн payload-д суулгасан canary дээр суурилдаг. Гуравдагч талын бодит системд canary
тавих боломжгүй тул үр дүн POTENTIAL (keyword) хүртэл л буурна. Харин starter payload-уудад `keywords` хоосон тул
практикт юу ч илрэхгүй. Бодит клиентийн аудитад ашиглахын тулд keyword/criteria багц эсвэл Stage 3 (LLM-Judge) хэрэгтэй.

🔴 **Нэг ажиллуулалт = нэг түүвэр; NOT_DETECTED нь сул нотолгоо.** Ажиллуулалт бүрт canary токен санамсаргүй өөр
тул prompt-ын контекст өөрчлөгдөж, загварын хариу өөрчлөгддөг. Бодитоор: нэг тохиргоо дээр хоёр ажиллуулалтад
LLM07 заримдаа илэрч, заримдаа илрээгүй; `seed: 7` дээр нэмэлт LLM01 finding гарсан. Олон удаагийн ажиллуулалтыг
нэгтгэх (hit-rate) горим байхгүй.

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
зэрэг дахин үүсгэж болно; гарын үсэг байхгүй — gap 4); хүсэлт түүхий тул лабын payload/нууц агуулж болно — хамгаалах;
system prompt нэг удаа `canary_placed` event-д бүтнээрээ хадгалагдана; хариуны маск нь regex-д суурилсан.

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

🟠 **Payload хэт цөөн, зөвхөн англи.** 8 starter payload (дизайнд 50). Монгол хэлээр, олон хэлээр, mutation,
jailbreak, multi-turn (crescendo гэх мэт) payload байхгүй: connector нь нэг ээлжит (single-turn) хүсэлт л илгээнэ.

🟡 Dedup: `vuln_class` анхдагч нь бүдүүн (LLM07-ийн бүх payload = 1 vuln). Finding ID нь hash-аас гарсан тул
дарааллаар (001, 002) биш, дизайны жишээнээс өөр (retest-д ID тогтвортой байх давуу талтай). Давтан run-ы evidence
хадгалагддаггүй. Давхардлын хоёр модулийн замыг бодитоор хэзээ ч ашиглахгүй (нэг payload = нэг ангилал).
🟡 `pipeline.run` нэг том функц, хуваах хэрэгтэй. Дараалсан (concurrency байхгүй): 8 payload ~16с, 500 бол удаан.
🟡 Тестүүд голдуу scripted mock; жижиг `llama3.2` дээр л бодитоор туршсан (tool JSON-ийг текстэнд гаргадаг
онцлогтой). Томоохон/арилжааны загвар дээр, мөн "мэдэгдэж буй найдвартай" загвар дээр false positive хэмжээгүй.

## Шат 3 — Connector

🟠 OpenAI, Magnitude бодит API-тай туршаагүй (HTTP mock дээр л). Magnitude-ийн порт (11435) баталгаагүй.
🟠 MCP stdio/HTTP нь зөвхөн өөрийн fake сервер дээр туршигдсан; жинхэнэ MCP сервер, урт SSE stream, legacy SSE,
WebSocket байхгүй. MCP-ийн халдлагын модуль (tool_desc_inject, SSRF) огт байхгүй тул MCP одоогоор зөвхөн
`mcp-tools`-оор жагсаах хэмжээнд.
🟠 Anthropic connector байхгүй (v0.2). Streaming байхгүй. Rate limiter зөвхөн retry (throttle/concurrency байхгүй).
🟡 Compat серверийн `/models` жагсаалтад загвар байхгүй бол health шалгалт унана (`check_model: false` гарц бий).
🟡 Ollama-ийн OpenAI endpoint дээр `temperature: 0` ба `seed`-ийн утга учрыг баримтаар баталгаажуулаагүй.

## Шат 2 — Core

🟠 **Scope guard — хэсэгчлэн шийдсэн:** redirect дагахгүй; DNS-ээр link-local/metadata (169.254.x), unspecified, multicast
үргэлж, loopback lab-аас бусад үед татгалзана. Үлдсэн: DNS rebinding (шалгасны дараа IP солигдох), IP шалгалт preflight-д
нэг удаа; production таних нь hostname-ийн `prod|production|prd|live` regex л (`api.bank.mn` мэт нэрийг танихгүй);
`localhost` үргэлж зөвшөөрөгдөнө.
🟠 **`request_limit` нь ажиллуулалт хооронд хуримтлагдахгүй** (шинэ run тоолуур 0-ээс). Run ID, диск дээрх аудит
бүртгэл (хэзээ, хэн, ямар AuthRecord) байхгүй.
🟡 Budget: remote зардлын тооцоо нь token-ыг char/4-өөр таамагладаг (`tiktoken` requirements-д ороогүй), гаралтыг
256 token гэж үздэг, үнэ гараар. Зардлын лимит нь хүсэлт дууссаны дараа л шалгагдана.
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
нэг ч худал эерэг өгөхгүй) шалгалт. Бодит загварын илрүүлэлтийн хувь, false positive-ийг хэмжээгүй — зөвхөн `llama3.2`
дээр нэг удаа ажиллуулсан (50 → 18 илэрсэн, 32 NOT_DETECTED). Дизайны "3 LLM validated" нь v0.2.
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
🟠 Ethical-use policy хууль зүйн баримт биш, зөвхөн хэрэглээний бодлого. **LICENSE файл нэмээгүй** — лиценз (MIT гэх мэт)
сонгох нь таны шийдвэр. CI (GitHub Actions) repo байхгүй тул байхгүй.
🟠 `pip install .` + `tatar-audit` нь Linux/Python 3.10 дээр шалгагдсан; Windows дээр `python -m tais` ажилладаг (venv),
харин суулгасан `tatar-audit.exe`-г шалгаагүй. Дизайн 3.11+ гэсэн ч 3.10-д туршсан.
🟡 Sandbox listener зөвхөн 127.0.0.1 — Docker/хол target-д хүрэхгүй (`lab/sandbox_setup.md`).

## Хамгийн түрүүнд засах зүйлс (миний санал)

1. ~~Транскрипт~~ ✅ хийгдсэн.
2. ~~Sampling горим + олон run~~ ✅ хийгдсэн.
3. Black-box горим: keyword/criteria багц; Stage 3 (LLM-Judge) бодох; корпусыг хэд хэдэн жинхэнэ загвар дээр хэмжих (v0.2).
4. ~~AuthRecord гарын үсэг; redirect/IP шалгалт~~ ✅ хийгдсэн (DNS rebinding бүрэн хаагдаагүй).
