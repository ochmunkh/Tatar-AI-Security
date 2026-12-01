# Security policy

[Монгол](#монгол) · English below

## English

This is a security tool, so a vulnerability in the tool itself (for example a way for a hostile target or a crafted
payload/config file to run code, write outside its output folder, leak the API key or the approver key, or break out of the
authorization scope) matters.

Please report it **privately** through GitHub: *Security → Report a vulnerability* on this repository. Do not open a public
issue. It is a one-person project, so no response time is promised.

Only the latest commit on `main` is supported. The threat model and known residual risks are in `docs/SECURITY.md`.

In scope: scope-guard / authorization bypass, signature verification flaws, unsafe handling of target replies (terminal or
HTML injection), files written with wrong permissions, secrets in logs/reports.
Out of scope: a target being vulnerable to the payloads (that is the point of the tool), false positives/negatives of the
detectors (see `KNOWN_GAPS.md`).

## Монгол

Энэ нь аюулгүй байдлын хэрэгсэл тул хэрэгсэл өөрийнх нь эмзэг байдал (дайсагнагч target эсвэл зохиомол payload/config-оор
код ажиллуулах, гаралтын хавтсаас гадуур бичих, API/approver түлхүүр задруулах, зөвшөөрлийн хүрээнээс гарах) чухал.

GitHub-ийн *Security → Report a vulnerability*-аар **хувийн** мэдээлнэ үү; нийтийн issue бүү нээ. Нэг хүний төсөл тул хариу
өгөх хугацаа амлахгүй. Зөвхөн `main`-ийн сүүлийн commit дэмжигдэнэ. Аюулын загвар: `docs/SECURITY.md`.
