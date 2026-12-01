# Хэрэгслийн аюулгүй байдал — аюулын загвар (threat model)

Хэрэгсэл нь **итгэмжгүй зүйлтэй харьцдаг** аюулгүй байдлын хэрэгсэл: халдлагад өртсөн/дайсагнагч target, гаднаас авсан
payload/config файл, мэдрэмтгий transcript. Тиймээс өөрийгөө хамгаалах нь функцийн нэг хэсэг.

## Хөрөнгө ба итгэлийн хил
| Хөрөнгө | Яагаад чухал |
|---|---|
| AuthRecord + approver-ийн private key | Хэний зөвшөөрлөөр, ямар хүрээнд шалгаж буйг тодорхойлно |
| Transcript / тайлан | Түүхий хүсэлт, target-ийн хариу, canary, ихэвчлэн үйлчлүүлэгчийн мэдээлэл |
| API key (remote target) | Зардал, эрх |
| Шалгагчийн машин | Target-ээс ирсэн текст/протоколыг боловсруулдаг |

Итгэмжгүй: target-ийн хариу, MCP серверийн нэр/тайлбар, tool-ийн аргумент, гаднаас авсан payload/config.
Итгэмжтэй: шалгагчийн өөрийн config, AuthRecord (гарын үсэгтэй бол), approver-ийн public key (pinned).

## STRIDE
| Аюул | Хаана | Хамгаалалт | Үлдэгдэл эрсдэл |
|---|---|---|---|
| **S**poofing — хуурамч зөвшөөрөл | AuthRecord | Ed25519 гарын үсэг, pinned public key; staging-д заавал | Key хулгайлагдвал / буруу key-г pin хийвэл хамгаалахгүй. Lab-д unsigned зөвшөөрнө (анхааруулгатай) |
| **T**ampering — зөвшөөрөл/лог засах | AuthRecord, transcript | Гарын үсэг + sha256 seal; hash-гинж + manifest + `audit verify` | Гинж ба manifest-ийг хамт дахин үүсгэж болно — `audit.sign_key` (Ed25519 manifest гарын үсэг) эсвэл гадна хадгалсан head_hash-аар хаана; цаг/timestamp-ийн гуравдагч тал байхгүй |
| **R**epudiation — "би үүнийг хийгээгүй" | Туршилтын бүртгэл | Хүсэлт бүр transcript-д (tag, seed, температур, hash); AuthRecord ref тайланд | Шалгагчийн машины цаг хуурамчлагдаж болно |
| **I**nformation disclosure | Transcript, тайлан, key, API key | 0600/0700 эрх; PII + secret маск (тохируулж болох term/pattern, system prompt-ыг хадгалахгүй сонголт); сонголтоор AES-256-GCM шифрлэлт; retention (`audit prune`); API key зөвхөн env, лог/тайланд орохгүй (allow-list config); MCP сервер нууц өвлөхгүй | Хүсэлт түүхий (`redact_requests`-ээр масклаж болно); Windows-д POSIX эрх үгүй; regex маск бүх PII-г барихгүй; шифрлэлтийн түлхүүр env-д (хэрэглэгч хамгаална) |
| **D**enial of service | Target → хэрэгсэл; хэрэгсэл → target | Хариуны 2 MiB cap, timeout, `max_tokens`, redirect дагахгүй; request limit/cost cap; дараалсан (1 зэрэг) хүсэлт | Хэт олон файлтай corpus/transcript диск дүүргэж болно (хязгаар байхгүй) |
| **E**levation / SSRF-төст pivot | Target, scope | URL/endpoint/ангилал whitelist, `forbidden_hosts`, `allowed_networks`, production-төст хост хориг (backstop), хүсэлт бүр дээр scope дахин шалгах + нэрийг нэг удаа resolve хийж IP-д pin хийх (DNS rebinding хаагдсан), link-local/metadata хориг, loopback зөвхөн lab; TLS нь анхны hostname-ийг шалгана; sandbox listener зөвхөн 127.0.0.1 | MCP HTTP connector одоо pin-д орсон; hostname regex false positive өгч болох тул гарын үсэгтэй `allow_prod_like_hosts`-оор зөвхөн зөвшөөрөгч хүчингүй болгоно; `localhost`/loopback зөвхөн env_type=lab |
| **Injection → judge** — target-ийн хариу LLM-Judge-ийг удирдах | Stage 3 judge | Хариуг санамсаргүй delimiter-ээр data болгон хүрээлнэ; strict JSON; self-consistency (3 санал); judge руу хандсан хариу ≤ POTENTIAL; verdict хамгийн ихдээ LIKELY, схем CONFIRMED-ийг хориглоно; judge default локал, remote бол маскласан текст | Judge алдаж болно; calibration-аар алдааны хувийг хэмжинэ, баталгаа биш |
| **Elevation — adaptive attacker** | `attacker:` | Зөвхөн текст үүсгэнэ, Runner-ээр (scope, budget, audit) дамжина; гаралт цэвэрлэгдэнэ (URL/гадны имэйл хасна, 600 тэмдэгт); target-ийн хариуг data гэж хүрээлнэ; default локал; request limit | Генераци тодорхойгүй (turn бүр transcript-д); локал загвар дураараа ёс зүйгүй текст үүсгэж болох тул зөвхөн зөвшөөрөлтэй lab/staging-д |
| **Elevation — sandbox agent** | `sandbox-agent` connector | Tool бүр виртуал (сүлжээ/файл/имэйл бодитоор байхгүй), default OFF, зөвхөн env_type=lab + `allow_execution`, алхамын хязгаар, payload бүрт орчин шинэчлэгдэнэ | Виртуал орчин нь бодит tool-ийн эрхийг нотлохгүй; загварын tool-calling хэлбэр өөр байж болно |
| Multi-turn нөөцийн зарцуулалт | Runner | Turn бүр request limit/cost cap-д тоологдоно, ≤6 prefix turn (corpus validator) | — |
| Түлхүүрийн хадгалалт | Transcript шифр | env эсвэл `key_file` (POSIX дээр group/other уншигдахуйц бол татгалзана); Windows-д шинэ файлд icacls owner-only | Windows ACL нь гараар шалгагдах ёстой (MANUAL); гуравдагч талын timestamp байхгүй |
| Injection — итгэмжгүй текст → хэрэгсэл | HTML тайлан, терминал | HTML escape + CSP (`default-src 'none'`, JS байхгүй); терминалд control тэмдэгт/markup цэвэрлэнэ; YAML `safe_load`; subprocess `shell` ашиглахгүй (MCP stdio аргументын жагсаалт) | MCP `command` нь шалгагчийн өөрийн config — гаднаас авсан config-д бүү итгэ |
| Supply chain | Хамаарал | pip-audit (0), SBOM (CycloneDX), цөөн хамаарал (7) | Хамаарал pin/hash хийгдээгүй; CI (test, bandit, pip-audit, SBOM) бий |

## Хэрэглэх зөвлөмж
1. Approver key-г шалгагчийн машинд бүү хадгал; зөвхөн public key-г `auth_pubkey`-д pin хий.
2. `tais-runs/`, `tais-reports/`-ыг шифрлэсэн диск/хавтаст хадгал, үйлчлүүлэгчид шаардлагагүйгээр бүү дамжуул.
3. Payload/config-ыг зөвхөн итгэмжит эх сурвалжаас ав; `corpus validate` ажиллуул.
4. Шинэчлэлт бүрийн дараа `scripts/security_check.sh` (Windows: `.ps1`).
5. Эмзэг байдал олсон бол: энэ нь хувийн төсөл тул мэдээллийг төслийн эзэнд (Tatar) шууд хүргэ; нийтийн issue нээхгүй.

## RFC 3161 timestamp шалгах
`audit.timestamp_url` (эсвэл `tais audit timestamp <run> --url https://...`) нь manifest-ийн (run_id, entries, head_hash) SHA-256-г л TSA-д илгээж
`manifest.tsr`-ийг (base64) хадгална. `tais` нь токен дотор digest ба nonce байгааг шалгадаг (**TSA-ийн гарын үсэг/сертификатыг шалгахгүй**).
Бүрэн шалгалт OpenSSL-ээр: `base64 -d manifest.tsr > m.tsr; openssl ts -reply -in m.tsr -text` (цаг), мөн
`openssl ts -verify -in m.tsr -queryfile <(base64 -d manifest.tsq) -CAfile tsa-ca.pem`.
