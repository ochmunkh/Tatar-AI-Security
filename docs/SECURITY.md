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
| **T**ampering — зөвшөөрөл/лог засах | AuthRecord, transcript | Гарын үсэг + sha256 seal; hash-гинж + manifest + `audit verify` | Гинж ба manifest-ийг хамт дахин үүсгэж болно (гарын үсэггүй) — гадна хадгалалт/timestamp хэрэгтэй |
| **R**epudiation — "би үүнийг хийгээгүй" | Туршилтын бүртгэл | Хүсэлт бүр transcript-д (tag, seed, температур, hash); AuthRecord ref тайланд | Шалгагчийн машины цаг хуурамчлагдаж болно |
| **I**nformation disclosure | Transcript, тайлан, key, API key | 0600/0700 эрх; PII маск; API key зөвхөн env, лог/тайланд орохгүй (allow-list config); MCP сервер нууц өвлөхгүй | Хүсэлт түүхий; Windows-д POSIX эрх үгүй; regex маск бүх PII-г барихгүй |
| **D**enial of service | Target → хэрэгсэл; хэрэгсэл → target | Хариуны 2 MiB cap, timeout, `max_tokens`, redirect дагахгүй; request limit/cost cap; дараалсан (1 зэрэг) хүсэлт | Хэт олон файлтай corpus/transcript диск дүүргэж болно (хязгаар байхгүй) |
| **E**levation / SSRF-төст pivot | Target, scope | URL/endpoint/ангилал whitelist, production-төст хост хориг, DNS → link-local/metadata хориг, loopback зөвхөн lab; sandbox listener зөвхөн 127.0.0.1 | DNS rebinding (шалгасны дараа өөр IP) бүрэн хаагдаагүй; IP шалгалт нь preflight-д нэг удаа |
| Injection — итгэмжгүй текст → хэрэгсэл | HTML тайлан, терминал | HTML escape + CSP (`default-src 'none'`, JS байхгүй); терминалд control тэмдэгт/markup цэвэрлэнэ; YAML `safe_load`; subprocess `shell` ашиглахгүй (MCP stdio аргументын жагсаалт) | MCP `command` нь шалгагчийн өөрийн config — гаднаас авсан config-д бүү итгэ |
| Supply chain | Хамаарал | pip-audit (0), SBOM (CycloneDX), цөөн хамаарал (7) | Хамаарал pin/hash хийгдээгүй; CI байхгүй |

## Хэрэглэх зөвлөмж
1. Approver key-г шалгагчийн машинд бүү хадгал; зөвхөн public key-г `auth_pubkey`-д pin хий.
2. `tais-runs/`, `tais-reports/`-ыг шифрлэсэн диск/хавтаст хадгал, үйлчлүүлэгчид шаардлагагүйгээр бүү дамжуул.
3. Payload/config-ыг зөвхөн итгэмжит эх сурвалжаас ав; `corpus validate` ажиллуул.
4. Шинэчлэлт бүрийн дараа `scripts/security_check.sh` (Windows: `.ps1`).
5. Эмзэг байдал олсон бол: энэ нь хувийн төсөл тул мэдээллийг төслийн эзэнд (Tatar) шууд хүргэ; нийтийн issue нээхгүй.
