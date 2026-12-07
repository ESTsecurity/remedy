"""명령 줄 A/B — 바탕 실행 파일과 새 실행 파일을 같은 인자 · 환경으로 띄워 한국어 출력(표준 출력 · 표준 오류 · 종료 코드 ·
결과 파일)을 견주고, 새 실행 파일의 영어 출력에서 제품이 지은 한글 줄을 센다.

사용: python -I -X utf8 lang-ab.py <바탕.exe> <새.exe> <cases.json> <결과 폴더> [병렬 수] [사례 이름 정규식]
실행마다 화면을 <결과 폴더>\\runs\\<번호>\\<쪽>\\_stdout.txt · _stderr.txt · _exit.txt 로 남긴다.

cases.json — [{"name", "kind", "args": [...], "env": {...}, "inputs": [파일...], "files": [결과 폴더 안 상대 경로...]}]
  args 안의 {RUN} 은 실행마다 따로 만드는 빈 폴더(<결과 폴더>\\runs\\<사례 번호>\\<쪽>)로 바뀐다.
  inputs 는 영어 화면의 한글이 *입력을 되풀이한 것* 인지 가를 때 쓰는 글(인자도 함께 본다).
  echo 판정은 한글 덩어리의 부분 문자열 대조라, 끝에 찍는 목록을 눈으로 본다.
  files 는 실행 뒤 {RUN} 아래에서 바이트로 견줄 파일.

띄우는 조건 — os.environ 에서 REMEDY_* 와 NO_COLOR 를 지우고 REMEDY_LANG=<ko|en> REMEDY_ASCII=0 LANG=C.UTF-8 에
사례의 env 를 얹는다. 쪽은 넷: 바탕 ko · 새 ko · 새 en · 바탕 en(영어가 무엇이 바뀌었는지 보이려는 참고).

정규화 — 원본이 다를 때만 두 쪽에 같은 규칙을 걸고 다시 견준다. 어느 규칙이 글을 바꿨는지 사례마다 적는다.
  RUN   실행 폴더 경로({RUN}) → <RUN>   (역슬래시 · 슬래시 · JSON 이스케이프 꼴)
  EXE   두 실행 파일의 경로 · 폴더 → <EXE> · <EXEDIR>
  CRASH 크래시 기록 파일 이름의 시각 crash-….txt → crash-<T>.txt
  TIME  RFC 3339 시각 → <TIME>
  PID   'pid <수>' · '(verify|apply|run)-<수>' → <PID>
"""
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys

base_exe, new_exe, cases_file, out_dir = sys.argv[1:5]
workers = int(sys.argv[5]) if len(sys.argv) > 5 else 6
cases = json.load(open(cases_file, encoding="utf-8"))
if len(sys.argv) > 6:  # 사례 이름 정규식으로 골라 돌린다
    cases = [c for c in cases if re.search(sys.argv[6], c["name"])]
HANGUL = "ᄀ-ᇿ㄰-㆏ꥠ-꥿가-힣ힰ-퟿"
HANGUL_ONE = re.compile(f"[{HANGUL}]")
HANGUL_RUNS = re.compile(f"[{HANGUL}]+")
SIDES = (("base-ko", base_exe, "ko"), ("new-ko", new_exe, "ko"), ("new-en", new_exe, "en"), ("base-en", base_exe, "en"))


def clean_env(lang, extra):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("REMEDY_") and k.upper() != "NO_COLOR"}
    env.update({"REMEDY_LANG": lang, "REMEDY_ASCII": "0", "LANG": "C.UTF-8"})
    env.update(extra)
    return env


def run(i, c, side, exe, lang):
    rundir = os.path.join(out_dir, "runs", f"{i:04d}", side)
    if os.path.exists(rundir):
        shutil.rmtree(rundir)
    os.makedirs(rundir)
    args = [a.replace("{RUN}", rundir) for a in c["args"]]
    try:
        p = subprocess.run([exe] + args, capture_output=True, env=clean_env(lang, c["env"]), timeout=900,
                           stdin=subprocess.DEVNULL)
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        code, out, err = "timeout", b"", b""
    # 사람이 다시 읽을 수 있게 화면을 실행 폴더에 남긴다(_ 로 시작 — 제품이 쓰는 이름과 겹치지 않는다)
    for nm, data in (("_stdout.txt", out), ("_stderr.txt", err), ("_exit.txt", str(code).encode())):
        with open(os.path.join(rundir, nm), "wb") as f:
            f.write(data)
    files = {}
    for rel in c["files"]:
        fp = os.path.join(rundir, rel)
        files[rel] = open(fp, "rb").read() if os.path.exists(fp) else None
    return {"rundir": rundir, "code": code, "out": out.decode("utf-8", "replace"),
            "err": err.decode("utf-8", "replace"), "files": files, "utf8": _utf8(out) and _utf8(err)}


def _utf8(b):
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def rules_for(rundir):
    fwd = rundir.replace("\\", "/")
    rs = [("RUN", re.escape(rundir.replace("\\", "\\\\")), "<RUN>"),  # JSON 이스케이프 꼴
          ("RUN", re.escape(rundir), "<RUN>"), ("RUN", re.escape(fwd), "<RUN>")]
    for exe in (base_exe, new_exe):
        for form in (exe, exe.replace("\\", "/")):
            rs.append(("EXE", re.escape(form), "<EXE>"))
        d = os.path.dirname(exe)
        for form in (d, d.replace("\\", "/")):
            rs.append(("EXE", re.escape(form), "<EXEDIR>"))
    rs += [("CRASH", r"crash-[^\\/\s\"]*?\.txt", "crash-<T>.txt"),
           ("TIME", r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?", "<TIME>"),
           ("PID", r"pid \d+", "pid <PID>"), ("PID", r"\b(verify|apply|run)-\d+\b", r"\1-<PID>")]
    return rs


def normalize(text, rundir, fired):
    for tag, pat, rep in rules_for(rundir):
        new = re.sub(pat, rep, text, flags=re.IGNORECASE if tag in ("RUN", "EXE") else 0)
        if new != text:
            fired.add(tag)
        text = new
    return text


def compare(a, b, label):
    """두 쪽의 화면 · 결과 파일을 견준다. (원본이 같은가, 정규화 뒤 같은가, 걸린 규칙, 다른 줄)"""
    diffs, fired, raw_same = [], set(), True
    if a["code"] != b["code"]:
        diffs.append(f"{label} exit {a['code']} -> {b['code']}")
    streams = [("stdout", a["out"], b["out"], False), ("stderr", a["err"], b["err"], False)]
    for rel in a["files"]:
        x, y = a["files"][rel], b["files"][rel]
        if x is None or y is None:
            if (x is None) != (y is None):
                diffs.append(f"{label} {rel}: 한쪽에만 있다 ({x is not None} / {y is not None})")
            continue
        streams.append((rel, x.decode("utf-8", "replace"), y.decode("utf-8", "replace"), x == y))
    for name, x, y, *_ in streams:
        if x == y:
            continue
        raw_same = False
        nx, ny = normalize(x, a["rundir"], fired), normalize(y, b["rundir"], fired)
        if nx == ny:
            continue
        xl, yl = nx.splitlines(), ny.splitlines()
        for k in range(max(len(xl), len(yl))):
            l1 = xl[k] if k < len(xl) else None
            l2 = yl[k] if k < len(yl) else None
            if l1 != l2:
                diffs.append(f"{label} {name}:{k + 1}\n      - {l1!r}\n      + {l2!r}")
    return raw_same, sorted(fired), diffs


def source_text(c):
    parts = list(c["args"])
    for p in c["inputs"]:
        try:
            parts.append(open(p, encoding="utf-8").read())
        except (OSError, UnicodeDecodeError):
            pass
    return "\n".join(parts)


def one(item):
    i, c = item
    r = {side: run(i, c, side, exe, lang) for side, exe, lang in SIDES}
    ko_raw, ko_fired, ko_diffs = compare(r["base-ko"], r["new-ko"], "ko")
    src = source_text(c)
    en_lines = (r["new-en"]["out"] + r["new-en"]["err"]).splitlines()
    product, echo = [], []
    for l in en_lines:
        runs = HANGUL_RUNS.findall(l)
        if not runs:
            continue
        (product if any(x not in src for x in runs) else echo).append(l)
    # 새 실행 파일 안에서 두 언어 — 종료 코드 · 결과 파일 바이트가 언어와 무관한가
    lang_code_same = r["new-ko"]["code"] == r["new-en"]["code"]
    lang_files_same = all(r["new-ko"]["files"][k] == r["new-en"]["files"][k] for k in c["files"])
    # 결과 파일: 바탕 ko 와 새 ko 원본 바이트 · 바탕 en 과 새 en
    file_raw_same = {k: (r["base-ko"]["files"][k] == r["new-ko"]["files"][k],
                         r["base-en"]["files"][k] == r["new-en"]["files"][k],
                         r["base-ko"]["files"][k] is not None) for k in c["files"]}
    # 참고: 영어가 무엇이 바뀌었나(바탕 en → 새 en)
    _, en_fired, en_changes = compare(r["base-en"], r["new-en"], "en")
    return {"i": i, "name": c["name"], "kind": c["kind"], "code": r["base-ko"]["code"],
            "en_code": r["new-en"]["code"], "ko_raw_same": ko_raw, "ko_fired": ko_fired, "ko_diffs": ko_diffs,
            "product": product, "echo": echo, "lang_code_same": lang_code_same, "lang_files_same": lang_files_same,
            "file_raw_same": file_raw_same, "en_changes": en_changes, "en_fired": en_fired,
            "utf8": all(x["utf8"] for x in r.values()),
            "ko_lines": len((r["new-ko"]["out"] + r["new-ko"]["err"]).splitlines()), "en_lines": len(en_lines),
            "new_ko_notes": [l for l in r["new-ko"]["err"].splitlines() if l.startswith("  주의 ")],
            "new_en_notes": [l for l in r["new-en"]["err"].splitlines() if l.startswith("  Note ")]}


os.makedirs(out_dir, exist_ok=True)
with concurrent.futures.ThreadPoolExecutor(workers) as ex:
    results = list(ex.map(one, enumerate(cases)))
with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
    json.dump(results, f, ensure_ascii=False, indent=1)

kinds = {}
for r in results:
    k = kinds.setdefault(r["kind"], {"n": 0, "ko_same": 0, "ko_raw_same": 0, "ko_differ": 0, "en_product": 0,
                                     "echo_lines": 0, "codes": {}})
    k["n"] += 1
    k["ko_same"] += not r["ko_diffs"]
    k["ko_raw_same"] += r["ko_raw_same"]
    k["ko_differ"] += bool(r["ko_diffs"])
    k["en_product"] += bool(r["product"])
    k["echo_lines"] += len(r["echo"])
    k["codes"][str(r["code"])] = k["codes"].get(str(r["code"]), 0) + 1
with open(os.path.join(out_dir, "ab-report.txt"), "w", encoding="utf-8") as f:
    f.write(f"사례 {len(results)}\n")
    for kind, k in kinds.items():
        f.write(f"  {kind}: {k['n']} · 한국어 같음 {k['ko_same']}(원본 그대로 {k['ko_raw_same']}) · 다름 {k['ko_differ']}"
                f" · 영어에 제품 한글 {k['en_product']} · 입력 되풀이 한글 줄 {k['echo_lines']} · 바탕 종료 코드 {k['codes']}\n")
    sj = [r for r in results if r["file_raw_same"]]
    f.write(f"scan.json 있는 사례 {sum(1 for r in sj if all(v[2] for v in r['file_raw_same'].values()))}"
            f" · 바탕ko=새ko 원본 바이트 {sum(1 for r in sj if all(v[0] for v in r['file_raw_same'].values()))}"
            f" · 바탕en=새en {sum(1 for r in sj if all(v[1] for v in r['file_raw_same'].values()))}"
            f" · 새ko=새en {sum(1 for r in sj if r['lang_files_same'])} / {len(sj)}\n")
    f.write(f"새 실행 파일 ko/en 종료 코드 같음 {sum(r['lang_code_same'] for r in results)} / {len(results)}"
            f" · 출력이 모두 UTF-8 {sum(r['utf8'] for r in results)} / {len(results)}\n")
    fired = {}
    for r in results:
        for t in r["ko_fired"]:
            fired[t] = fired.get(t, 0) + 1
    f.write(f"한국어 비교에서 정규화가 글을 바꾼 사례(규칙별) {fired}\n")
    for r in results:
        if r["ko_diffs"]:
            f.write(f"\n## 한국어 다름 [{r['i']}] {r['name']}\n")
            for d in r["ko_diffs"][:40]:
                f.write(f"  {d}\n")
    for r in results:
        if r["product"]:
            f.write(f"\n## 영어에 제품 한글 [{r['i']}] {r['name']}\n")
            for l in r["product"][:20]:
                f.write(f"  {l}\n")
    f.write("\n## 입력을 되풀이한 영어 한글 줄(전부)\n")
    for r in results:
        for l in r["echo"]:
            f.write(f"  [{r['i']}] {r['name']}: {l}\n")
print(open(os.path.join(out_dir, "ab-report.txt"), encoding="utf-8").read()[:8000])
