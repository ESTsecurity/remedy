"""EDK II PXE 점검 룰(`plugins/edk2-pxe-check-linux`)의 Supermicro 보드 표 조각을 짓는다.

입력: `clean.py` 가 낸 공지 표(TSV · table · section · product · fixed 네 칸). 룰 0.3.0 이 쓴 표(2026-12-03 받음 · 282행)는
      같은 폴더의 `smc-table.tsv` 다.
출력(<출력 폴더>):
  review.txt   — 행마다 구역 · 공지 칸 · 고친 판 · 펼친 이름
  groups.json  — 고친 판 → 이름 · 범위 행 · 요청 행 · 두 판에 걸린 이름(conflicts)
  vuln.yaml    — 고친 판마다 `board_name` 정규식 + `pkg_version_lt` 한 묶음 → 룰의 `smc_vuln` 의 `any:` 아래
  listed.yaml  — 고친 판이 한 판인 보드(범위 행 · By request 빼고)의 정규식 → 룰의 `smc_listed` 의 `value: >-` 아래
  request.yaml — By request 보드의 정규식 → 룰의 `smc_request` 의 `value: >-` 아래
  세 YAML 조각은 그 자리의 들여쓰기 그대로 낸다.

쓰는 법: python3 gen.py <공지 표 TSV> <출력 폴더>   (Windows 는 `python -I -X utf8`)
공지가 바뀌면 새 표를 `clean.py` 로 만들어 `smc-table.tsv` 와 견준다(diff). 펼치는 규칙으로 읽히지 않는 새 칸은 MANUAL 에,
판 칸이 한 판이 아닌 새 행은 RANGE_LO 에 손으로 적는다(판 꼴이 아니면 assert 가 멈춘다). conflicts 가 0 이 아니면 한 이름이
두 판에 걸린 것이다 — 공지 원문을 보고 가린다. 조각을 갈아 끼우면 룰 머리의 표 설명(받은 날 · 행 수)을 고치고
`linux/edk2-pxe-verify.sh` 를 다시 돈다.
"""
import collections
import json
import re
import sys

SRC, OUT = sys.argv[1], sys.argv[2]

# 펼치는 규칙으로 읽히지 않는 행 — 손으로 적는다(근거: 공지 칸 그대로 · 공지의 다른 행과 같은 꼴).
MANUAL = {
    "B2SS1/2(-H)-MTF": ["B2SS1-MTF", "B2SS2-MTF", "B2SS1-H-MTF", "B2SS2-H-MTF"],
    "A3SPI-4C/8C-LN6PF/HLN4F": ["A3SPI-4C-LN6PF", "A3SPI-8C-LN6PF", "A3SPI-4C-HLN4F", "A3SPI-8C-HLN4F"],
    "A3SSV-8C/16C/24C-SPLN10F": ["A3SSV-8C-SPLN10F", "A3SSV-16C-SPLN10F", "A3SSV-24C-SPLN10F"],
    "M11SDV-4/8C(T)-LN4F": ["M11SDV-4C-LN4F", "M11SDV-4CT-LN4F", "M11SDV-8C-LN4F", "M11SDV-8CT-LN4F"],
}
# 판 칸이 한 판이 아닌 행 — 아래(lo) 미만만 취약, 그 위는 견주지 않는다(확인 필요).
RANGE_LO = {"3.7 (Milan)/3.8 (Rome)": "3.7", "v 2.4.a": "2.4a"}
VERSION = re.compile(r"^[0-9]+\.[0-9]+[a-z]?$")


def board_cell(product):
    parts = re.split(r"\s[–-]\s", product)
    return parts[1].strip() if len(parts) >= 3 else product.strip()


def parens(name):
    """`X14SBI-(T)F` → X14SBI-TF · X14SBI-F (괄호 안을 넣은 것 · 뺀 것)."""
    m = re.search(r"\(([^()]*)\)", name)
    if not m:
        return [name.rstrip("-")]
    out = []
    for fill in (m.group(1), ""):
        out += parens(name[: m.start()] + fill + name[m.end():])
    return out


def expand(cell):
    cell = re.sub(r"\s\([0-9]+MB\)$", "", cell)
    if cell in MANUAL:
        return MANUAL[cell]
    if " / " in cell:
        return [n for p in cell.split(" / ") for n in expand(p)]
    parts = cell.split("/")
    first, names = parts[0], [parts[0]]
    for p in parts[1:]:
        if p.startswith("-"):
            names.append(first.split("-")[0] + p)
        elif p[:3] == first[:3] and len(p) > 5:
            names.append(p)
        elif "-" in first:
            names.append(first[: first.rindex("-") + 1] + p)
        else:
            names.append(first + "-" + p)
    out = []
    for n in names:
        out += parens(n)
    return out


rows = [l.split("\t") for l in open(SRC, encoding="utf-8").read().splitlines()[1:]]
fixed_names = collections.defaultdict(set)   # 고친 판 → 이름
range_names = collections.defaultdict(set)   # lo → 이름
request_names = set()
seen = collections.defaultdict(set)          # 소문자 이름 → 판 칸
review = []
for _t, section, product, fix in rows:
    cell = re.sub(r"\s\([0-9]+MB\)$", "", board_cell(product))
    if cell == "X12SPM Series":
        names = ["X12SPM-*"]
    else:
        # 공지 칸 그대로도 넣는다 — DMI 가 묶은 이름을 그대로 내는 보드가 있다(X9SRH-7F/7TF · linux-hardware.org)
        literal = {cell} if ("/" in cell or "(" in cell) and " " not in cell else set()
        names = sorted(set(expand(cell)) | literal)
    review.append(f"{section}\t{product}\t{fix}\t{' | '.join(names)}")
    for n in names:
        seen[n.lower()].add(fix)
    if fix == "By request":
        request_names.update(names)
    elif fix in RANGE_LO:
        range_names[RANGE_LO[fix]].update(names)
    else:
        v = fix[2:] if fix.startswith("v ") else fix
        assert VERSION.match(v), fix
        fixed_names[v].update(names)

conflicts = {n: sorted(f) for n, f in seen.items() if len(f) > 1}
open(OUT + "/review.txt", "w", encoding="utf-8").write("\n".join(review) + "\n")
json.dump(
    {
        "fixed": {k: sorted(v) for k, v in fixed_names.items()},
        "range": {k: sorted(v) for k, v in range_names.items()},
        "request": sorted(request_names),
        "conflicts": conflicts,
    },
    open(OUT + "/groups.json", "w", encoding="utf-8"),
    ensure_ascii=False,
    indent=1,
)
print("rows", len(rows), "fixed versions", len(fixed_names), "names fixed", sum(map(len, fixed_names.values())),
      "range", sum(map(len, range_names.values())), "request", len(request_names), "conflicts", len(conflicts))
for n, f in conflicts.items():
    print("CONFLICT", n, f)


# ── YAML 조각 ──────────────────────────────────────────────────────────────────────────────────
META = set("\\.+*?()[]{}|^$# ")


def esc(name):
    if name.endswith("-*"):
        return esc(name[:-2]) + "-[0-9A-Z]+"
    return "".join("\\" + c if c in META else c for c in name)


def regex_block(names, indent):
    pad = " " * indent
    body = [esc(n) for n in sorted(names, key=str.lower)]
    lines, cur = [], "(?ix)^(?:"
    for i, b in enumerate(body):
        part = b + (" |" if i < len(body) - 1 else "")
        if len(pad) + len(cur) + 1 + len(part) > 118:
            lines.append(cur)
            cur = part
        else:
            cur = (cur + " " + part) if cur else part
    lines.append(cur + " )$")
    return "\n".join(pad + l for l in lines)


sections = collections.defaultdict(list)
for _t, section, product, fix in rows:
    v = RANGE_LO.get(fix) or (fix[2:] if fix.startswith("v ") else fix)
    if section not in sections[v]:
        sections[v].append(section)


def vkey(v):
    return [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-z]+", v)]


out = []
groups = [(v, fixed_names[v] | range_names.get(v, set())) for v in fixed_names]
groups += [(v, n) for v, n in range_names.items() if v not in fixed_names]
for v, names in sorted(groups, key=lambda g: vkey(g[0])):
    out.append(f"            # {v} — {' · '.join(s for s in sections[v] if s)}")
    out.append("            - all:")
    out.append("                - field: board_name")
    out.append("                  op: matches")
    out.append("                  value: >-")
    out.append(regex_block(names, 20))
    out.append(f'                - {{ field: version, op: pkg_version_lt, value: "{v}" }}')
open(OUT + "/vuln.yaml", "w", encoding="utf-8").write("\n".join(out) + "\n")
listed = set().union(*fixed_names.values())
open(OUT + "/listed.yaml", "w", encoding="utf-8").write(regex_block(listed, 12) + "\n")
open(OUT + "/request.yaml", "w", encoding="utf-8").write(regex_block(request_names, 12) + "\n")
print("listed", len(listed), "groups", len(groups))
