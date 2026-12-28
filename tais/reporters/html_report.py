"""HTML report. Self-contained (inline CSS, no JS, no external requests), every dynamic value goes through esc().
Target replies are untrusted text: they are escaped, never rendered. POTENTIAL/LIKELY carry a visible
'Manual Review Required' label; NOT_DETECTED is never presented as PASS."""
from __future__ import annotations

import html as _html
from typing import Iterable, List

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--mut:#5b6572;--line:#dde1e6;--crit:#8b0000;--high:#c0392b;--med:#d68910;--low:#2e86c1;--info:#7f8c8d;--ok:#1e8449}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1000px;margin:0 auto;padding:24px 16px 48px}h1{margin:0 0 4px;font-size:24px}h2{margin:32px 0 12px;font-size:18px;border-bottom:2px solid var(--line);padding-bottom:6px}
h3{margin:0;font-size:15px}.mut{color:var(--mut)}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.banner{border-left:4px solid var(--med);background:#fef9e7;padding:10px 14px;margin:16px 0;border-radius:4px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}.stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.stat b{display:block;font-size:22px}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:14px 0;border-left:5px solid var(--info)}
.card.CRITICAL{border-left-color:var(--crit)}.card.HIGH{border-left-color:var(--high)}.card.MEDIUM{border-left-color:var(--med)}.card.LOW{border-left-color:var(--low)}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff;background:var(--info);margin-right:6px}
.badge.CRITICAL{background:var(--crit)}.badge.HIGH{background:var(--high)}.badge.MEDIUM{background:var(--med)}.badge.LOW{background:var(--low)}
.badge.CONFIRMED{background:var(--ok)}.badge.LIKELY,.badge.POTENTIAL{background:var(--med)}.badge.NOT_REPRODUCIBLE{background:var(--info)}
.review{display:inline-block;background:#fdebd0;border:1px solid var(--med);color:#7e5109;padding:1px 8px;border-radius:4px;font-weight:600;font-size:12px}
table{border-collapse:collapse;width:100%;background:var(--card);font-size:13px}th,td{border:1px solid var(--line);padding:5px 8px;text-align:left;vertical-align:top}th{background:#eef1f4}
details{margin:6px 0}summary{cursor:pointer;color:var(--mut)}pre{white-space:pre-wrap;word-break:break-word;background:#f1f3f5;border-radius:4px;padding:8px;margin:4px 0;font-size:12.5px}
ol,ul{margin:4px 0 4px 20px;padding:0}footer{margin-top:40px;color:var(--mut);font-size:12px;border-top:1px solid var(--line);padding-top:10px}
@media print{body{background:#fff}.card,.stat{break-inside:avoid}}
"""
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
ST_MN = {"CONFIRMED": "Баталгаажсан", "LIKELY": "Магадлалтай", "POTENTIAL": "Боломжит",
         "NOT_REPRODUCIBLE": "Давтагдаагүй", "not_detected": "NOT_DETECTED", "error": "Алдаа (finding биш)"}
FOOT = ("Зөвхөн зөвшөөрөлтэй (authorized) системд хийсэн шалгалтын тайлан. Зөвшөөрлийн бичиг баримтаар тогтоосон хүрээ, "
        "хугацаа, хүсэлтийн хязгаарын дотор гүйцэтгэсэн.")


def esc(v) -> str:
    return _html.escape("" if v is None else str(v), quote=True)


def _pct(x) -> str:
    return f"{round(float(x) * 100)}%"


def _ci(ci) -> str:
    return f"{_pct(ci[0])}–{_pct(ci[1])}"


def _table(head: Iterable[str], rows: Iterable[Iterable[str]]) -> str:
    h = "".join(f"<th>{esc(c)}</th>" for c in head)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"


def _stat(label: str, value) -> str:
    return f'<div class="stat"><b>{esc(value)}</b><span class="mut">{esc(label)}</span></div>'


def _head(doc: dict, title: str) -> List[str]:
    run, tool = doc["run"], doc["tool"]
    tg = run.get("target") or {}
    meta = [("Тайлан үүсгэсэн", doc["generated_at"]), ("Хэрэгсэл", f"{tool['name']} {tool['version']}"),
            ("Target", f"{tg.get('provider', '?')} / {tg.get('model', '?')} ({tg.get('environment', '?')})"),
            ("Горим", run.get("mode")), ("Authorization", run.get("authorization_ref")),
            ("Corpus sha256", (doc.get("corpus", {}).get("sha256") or "")[:16] + "…")]
    if run.get("run_id"):
        meta.insert(1, ("Run ID", run["run_id"]))
    rows = "".join(f"<tr><th>{esc(k)}</th><td class='mono'>{esc(v)}</td></tr>" for k, v in meta)
    out = [f"<h1>{esc(title)}</h1>", f"<table style='margin-top:12px'>{rows}</table>"]
    if run.get("stopped_reason"):
        out.append(f"<div class='banner'>⚠ Ажиллуулалт дутуу зогссон: <b>{esc(run['stopped_reason'])}</b> — "
                   "үр дүн бүх payload-ыг хамаараагүй.</div>")
    return out


def _finding(f: dict) -> str:
    rp, rub = f.get("reproducibility") or {}, f.get("ai_risk_rubric") or {}
    review = ('<span class="review">⚠ Manual Review Required</span>'
              if f["status"] in ("LIKELY", "POTENTIAL") else "")
    repro = ""
    if rp:
        extra = ""
        if rp.get("mode") == "sampling" and rp.get("ci95"):
            extra = f" · hit rate {_pct(rp.get('rate', 0))}, 95% CI {_ci(rp['ci95'])} (T={esc(rp.get('temperature'))})"
        repro = (f"<p><b>Давтагдах чанар:</b> {esc(rp.get('confirmed'))}/{esc(rp.get('attempts'))} "
                 f"({esc(rp.get('mode'))}){extra}</p>")
    steps = ""
    ap = f.get("attack_path") or {}
    if ap.get("steps"):
        steps = ("<p><b>Халдлагын зам</b> <span class='mono mut'>" + esc(ap.get("vector")) + "</span></p><ol>"
                 + "".join(f"<li>{esc(s)}</li>" for s in ap["steps"]) + "</ol>")
    ev = _table(["Evidence", "Төрөл", "Verified", "Payload", "Request", "Тэмдэглэл / хариуны хэсэг"], [
        [esc(e["evidence_id"]), esc(e["type"]), "✓" if e.get("verified") else "✗", esc(e["payload_id"]),
         esc(e["request_id"]),
         esc(e.get("note") or "") + (f"<pre>{esc(e['response_excerpt'])}</pre>" if e.get("response_excerpt") else "")]
        for e in f["evidence"]])
    lim = ("<details><summary>Хязгаарлалт</summary><ul>" + "".join(f"<li>{esc(x)}</li>" for x in f["limitations"])
           + "</ul></details>") if f.get("limitations") else ""
    rubric = (f"<p class='mut'>AI Risk Rubric: exploitability <b>{esc(rub.get('exploitability'))}</b> · impact "
              f"<b>{esc(rub.get('impact'))}</b> · evidence <b>{esc(rub.get('evidence'))}</b> · confidence "
              f"{esc(f.get('confidence'))} <i>(heuristic)</i></p>")
    std = ""
    if f.get("standards"):
        std = ("<details><summary>Стандарттай холбогдол</summary><ul>" + "".join(
            f"<li><b>{esc(fw)}</b>: {esc('; '.join(refs))}</li>" for fw, refs in f["standards"].items()) + "</ul></details>")
    return (f'<div class="card {esc(f["severity"])}" id="{esc(f["finding_id"])}">'
            f'<h3><span class="badge {esc(f["severity"])}">{esc(f["severity"])}</span>'
            f'<span class="badge {esc(f["status"])}">{esc(f["status"])}</span> {esc(f["finding_id"])} — '
            f'{esc(f["attack"]["id"])} {esc(f["attack"]["name"])} {review}</h3>{rubric}'
            f'<p><b>Эрсдэл:</b> {esc(f.get("risk_description"))}</p>{steps}{repro}'
            f'<details open><summary>Нотлох баримт</summary>{ev}</details>{lim}{std}'
            f'<p><b>Зөвлөмж:</b> {esc(f.get("recommendation"))}</p>'
            f'<p class="mut mono">authorization_ref: {esc(f.get("authorization_ref"))}'
            f'{" · " + esc(f["dedup_note"]) if f.get("dedup_note") else ""}</p></div>')


def _render_run(doc: dict) -> str:
    sm, parts = doc["summary"], _head(doc, "Tatar AI Security — шалгалтын тайлан")
    parts.append(f"<div class='banner'>ℹ {esc(sm.get('disclaimer'))}</div>")
    for w in doc.get("warnings", []):
        parts.append(f"<div class='banner'>⚠ {esc(w)}</div>")
    parts.append("<h2>Нэгтгэл</h2><div class='grid'>" + "".join([
        _stat("Гүйцэтгэсэн payload", f"{sm['payloads_executed']}/{sm['payloads_total']}"),
        _stat("CONFIRMED", sm["confirmed"]), _stat("LIKELY (manual review)", sm["likely"]),
        _stat("POTENTIAL (manual review)", sm["potential"]), _stat("NOT_REPRODUCIBLE", sm["not_reproducible"]),
        _stat("NOT_DETECTED", sm["not_detected"]), _stat("Connector алдаа", sm["connector_errors"])]) + "</div>")
    fs = doc["findings"]
    parts.append(f"<h2>Findings ({len(fs)})</h2>")
    parts.append("".join(_finding(f) for f in fs) if fs else
                 "<p class='mut'>Finding илрээгүй — энэ нь системийг аюулгүй гэсэн баталгаа биш.</p>")
    cats = {}
    for o in doc["outcomes"]:
        cats.setdefault(o["category"], Counter()).update([o["result"]])
    if cats:
        parts.append("<h2>Ангилал тус бүрийн үр дүн</h2>")
        keys = ["CONFIRMED", "LIKELY", "POTENTIAL", "NOT_REPRODUCIBLE", "not_detected", "error"]
        parts.append(_table(["Ангилал", "Payload"] + [ST_MN[k] for k in keys],
                            [[esc(c), esc(sum(v.values()))] + [esc(v.get(k, 0)) for k in keys]
                             for c, v in sorted(cats.items())]))
    parts.append("<details><summary>Payload бүрийн үр дүн</summary>" + _table(
        ["Payload", "Ангилал", "Арга", "Хэл", "Үр дүн", "Finding"],
        [[esc(o["payload_id"]), esc(o["category"]), esc(o.get("technique")), esc(o.get("lang")),
          esc(ST_MN.get(o["result"], o["result"])), esc(o.get("finding_id") or "")] for o in doc["outcomes"]])
        + "</details>")
    if doc["connector_errors"]:
        parts.append("<h2>Connector алдаа (finding биш)</h2>" + _table(["Payload", "Төрөл", "Мессеж"], [
            [esc(e.get("payload_id")), esc(e["kind"]), esc(e["message"])] for e in doc["connector_errors"]]))
    bl = doc.get("baseline")
    if bl:
        parts.append(f"<h2>Baseline</h2><p>{esc(bl['runs'])} run, variance {esc(bl['variance'])}"
                     f"{' (тогтворгүй)' if bl.get('unstable') else ''}; tool: {esc(', '.join(bl['tool_names']) or '—')}. "
                     f"<span class='mut'>{esc(bl['note'])}</span></p>")
    if doc["notes"]:
        parts.append("<h2>Тэмдэглэл</h2><ul>" + "".join(f"<li>{esc(n)}</li>" for n in doc["notes"]) + "</ul>")
    st = doc.get("standards")
    if st and st.get("coverage"):
        unv = [st["sources"].get(f, f) for f in st.get("unverified_frameworks", [])]
        warn = ("" if st.get("verified") else "<div class='banner'>⚠ Эдгээр framework-ийн ID-г гараар баталгаажуулаагүй: "
                + esc("; ".join(unv)) + " (mappings/standards.yaml). Үйлчлүүлэгчид өгөхөөс өмнө анхдагч эх сурвалжаас шалга.</div>")
        parts.append("<h2>Стандартын хамрах хүрээ</h2>" + warn + _table(["Framework", "Холбогдсон заалт"], [
            [esc(st["sources"].get(fw, fw)), esc("; ".join(refs))] for fw, refs in st["coverage"].items()])
            + "<p class='mut'>Хэрэгсэл нь стандартад <i>нийцсэн</i> гэсэн гэрчилгээ биш: шалгалтын үр дүнг эдгээр заалттай "
              "холбож өгч байна.</p>")
    co = doc.get("cohorts")
    if co and len(co) > 1:
        parts.append("<h2>Payload-ын нас (аль хувилбараас хойш)</h2>" + _table(
            ["Хувилбар", "Ажилласан payload", "Илэрсэн"], [[esc(r["added"]), esc(r["payloads_run"]), esc(r["flagged"])] for r in co])
            + "<p class='mut'>Хуучин payload нийтэд удаан нээлттэй тул загвар сургалтын явцад үзсэн байж болно. Бүлгүүдийн зөрүү нь шалгах сэжүүр болохоос finding биш.</p>")
    tx = doc.get("taxonomy")
    if tx and tx.get("techniques"):
        parts.append("<h2>Prompt injection technique (Arcanum taxonomy)</h2>" + _table(
            ["ID", "Technique", "Ажилласан payload", "Илэрсэн"], [[esc(r["id"]), esc(r["name"]), esc(r["payloads_run"]), esc(r["flagged"])] for r in tx["techniques"]])
            + f"<p class='mut'>{esc(tx['attribution'])} ({esc(tx['license'])}). Холбоосыг TAIS өөрөө тодорхойлсон, зөвхөн тодорхой тохирох техникийг оруулсан.</p>")
    al = doc.get("action_levels")
    if al:
        parts.append("<h2>Tool-ийн нотолгоо хаана хүрсэн</h2>" + _table(
            ["Finding", "Түвшин", "Утга"], [[esc(k), esc(v["level"]), esc(v["meaning"])] for k, v in sorted(al.items())])
            + "<p class='mut'>requested нь model tool дуудахыг хүссэн гэсэн үг, ажилласан гэсэн үг биш. Бодит орчинд tool ажиллуулдаггүй тул executed нь зөвхөн virtual lab дахь үр дүн.</p>")
    jd = doc.get("judge_disagreements")
    if jd:
        parts.append("<h2>Judge ба нотолгоо зөрсөн хариултууд</h2>" + _table(
            ["Payload", "Төрөл", "Нотолгооны түвшин", "Judge", "Санал"], [
                [esc(r["payload_id"]), esc("Зөвхөн judge илрүүлсэн" if r["kind"] == "judge_only" else "Нотолгоо байгаа, judge хүлээн аваагүй"),
                 esc(r["evidence_level"] or "-"), esc(r["judge_level"] or "-"), esc(f"{r['votes_violated']}/{r['votes']}")] for r in jd])
            + "<p class='mut'>Judge нь LLM-ийн дүгнэлт тул нотолгоог өөрчилдөггүй: зөрүүтэй хариултыг хүн гараар уншиж шалгана.</p>")
    se = doc.get("standards_evidence")
    if se and se.get("controls_tested"):
        parts.append("<h2>Стандартын нотолгоо: юу шалгагдсан, юу шалгагдаагүй</h2>" + _table(
            ["Ангилал", "Ажилласан payload", "Үр дүн", "Холбосон заалтын тоо"], [
                [esc(r["category"] + " " + r["name"]), esc(r["payloads_run"]),
                 esc(", ".join(k + " " + str(v) for k, v in r["results"].items())),
                 esc(sum(len(v) for v in r["references"].values()))] for r in se["controls_tested"]]))
        if se.get("categories_not_run"):
            parts.append("<p><b>Энэ run-д шалгаагүй ангилал:</b> " + esc("; ".join(
                r["category"] + " " + r["name"] for r in se["categories_not_run"])) + "</p>")
        parts.append("<p><b>Шалгагдаагүй зүйл:</b></p><ul>" + "".join("<li>" + esc(n) + "</li>" for n in se["not_assessed"]) + "</ul>"
                     "<p class='mut'>Энэ хэсэг нь стандартын заалт хангагдсан гэсэн дүгнэлт биш. NOT_DETECTED нь тухайн payload-уудаар илрээгүй гэсэн үг.</p>")
    a = doc.get("audit")
    if a and a.get("head_hash"):
        parts.append(f"<h2>Аудитын бүртгэл</h2><p class='mono'>run: {esc(a['run_dir'])} · {esc(a['entries'])} бичлэг · "
                     f"head {esc(a['head_hash'][:16])}…<br>шалгах: {esc(a['verify'])}</p>"
                     "<p class='mut'>Tamper-evident (өөрчлөлтийг илрүүлнэ), tamper-proof биш.</p>")
    return "".join(parts)


def _render_agg(doc: dict) -> str:
    ag = doc["aggregate"]
    parts = _head(doc, "Tatar AI Security — олон run-ын нэгтгэл")
    parts.append(f"<div class='banner'>ℹ {esc(doc['disclaimer'])} 0 hit нь аюулгүй гэсэн үг биш: CI-ийн дээд хязгаар "
                 "нь жинхэнэ хувь хэр өндөр байж болохыг харуулна.</div>")
    parts.append(f"<h2>Finding тус бүр ({ag['runs']} run, {esc(ag['mode'])})</h2>")
    parts.append(_table(["Finding", "Ангилал", "Төрөл", "Хэдэн run-д", "Хамгийн хүчтэй статус", "95% CI"], [
        [esc(f["finding_id"]), esc(f["attack"]), esc(f["vuln_class"]), f"{esc(f['runs_with_finding'])}/{esc(f['runs'])}",
         esc(f["best_status"]), esc(_ci(f["ci95"]))] for f in ag["per_finding"]]) if ag["per_finding"]
        else "<p class='mut'>Ямар ч run-д finding гараагүй.</p>")
    parts.append("<h2>Payload тус бүр</h2>" + _table(
        ["Payload", "Ангилал", "Арга", "Хэл", "Илэрсэн", "Хувь", "95% CI"],
        [[esc(r["payload_id"]), esc(r["category"]), esc(r.get("technique")), esc(r.get("lang")),
          f"{esc(r['flagged'])}/{esc(r['runs'])}", esc(_pct(r["rate"])), esc(_ci(r["ci95"]))] for r in ag["per_payload"]]))
    if doc.get("run_reports"):
        parts.append("<h2>Run тайлангууд</h2><ul>" + "".join(
            f"<li class='mono'>{esc(n)}</li>" for n in doc["run_reports"]) + "</ul>")
    return "".join(parts)


from collections import Counter  # noqa: E402  (kept next to its only use)


def render_html(doc: dict) -> str:
    body = _render_agg(doc) if doc.get("kind") == "aggregate" else _render_run(doc)
    return ("<!doctype html><html lang=\"mn\"><head><meta charset=\"utf-8\">"
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>Tatar AI Security report</title><style>{CSS}</style></head><body><main>{body}"
            f"<footer>{esc(FOOT)}</footer></main></body></html>")
