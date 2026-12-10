"""rc 묶음 A/B 짝의 원문 대조 — 지난 공개본(a)과 이번 판(b)이 남긴 짝 파일을 줄마다 견주고, 휘발 칸만 든 줄을 뺀 차이를 모은다.

rc 묶음(`linux/rc-bundle.sh` · `host/Invoke-RcBundle.ps1`)의 A/B 단계는 종료 코드로만 판정한다 — 화면 · JSON 의 차이는 사람이 본다
(`docs/개발-안내.md` *출시 검증*). 이 도구는 그 '사람이 볼 차이' 를 짝마다 모아 센다. 2026-12-09 · 12-10 출시에서 리눅스 321짝 ·
Windows 226짝을 이 규칙으로 쟀다(세션에서 쓰던 일회용 판을 옮긴 것).

사용:
    python -I -X utf8 testbed/harness/host/ab-pairs.py [--mask <정규식>]... [--top <수>] <결과 폴더>...
    python -I -X utf8 testbed/harness/host/ab-pairs.py --selftest

  <결과 폴더> 는 A/B 단계의 폴더(예: `rc-1.35.0/linux/ab-installs` · `rc-…/windows/outside`) — 여럿을 한 번에 준다.
  --mask 는 휘발 칸에 더할 정규식(되풀이) — 엔진 출시면 두 판의 문자열(예: `1\\.3[45]\\.0` — JSON 의 판 칸까지 가린다).

짝 — 폴더 안의 파일 이름이 한 자리만 다른 둘: `/a/`↔`/b/` · `-a-`↔`-b-` · `-a.`↔`-b.` · 이름 머리 `a-`↔`b-`.
짝 표지 — 내용 안의 `/a/` · `-a-` · `_a.` 같은 자리(앞이 `/` `_` `\\` `-` · 뒤가 `-` `/` `.` `_` `\\`)의 a 와 b 를 **양쪽 모두** `<S>` 로
  바꾼 뒤 견준다. 한쪽만 바꾸면 base64 · 해시 속의 `/a/` 가 거짓 차이가 된다(2026-12-09 에 밟음).
휘발 칸 — 이 꼴이 든 줄은 차이에서 뺀다: 실행 번호(`run-…` · `"run_id"`) · 시각(ISO · `YYYYMMDDTHHMMSSZ`) · pid · ppid · 걸린 시간
  (초 · ms · 경과 · elapsed · started_at · finished_at · duration) · remedy-net 결과 파일 이름 · 프로그램 판 머리(`전용백신 X.Y.Z` ·
  `Dedicated Cleaner X.Y.Z`) · 룰셋 판(`룰 YYYY.MM.DD[.N]` · `rules YYYY.MM.DD[.N]`) · 컨테이너 점검의 진행 박동(`받은 양 N MiB` —
  시점마다 찍히는 수). 룰마다의 판 줄(`(evilai-locust 0.2.1)`)은 가리지 않는다 — 룰만 바뀐 출시에서 그 줄이 나오는지 사람이 본다.

출력 — `짝 N · 휘발 칸 밖 다른 줄 M (종류 K)` 다음에 많은 차례로 줄과 그 줄이 처음 나온 a 쪽 파일.
종료 코드 — 0 = 휘발 칸 밖 차이 없음 · 1 = 남은 차이가 있다(의도한 줄인지 사람이 정한다) · 2 = 인자 오류 · 짝이 하나도 없다.
"""
import argparse
import collections
import difflib
import os
import re
import sys
import tempfile

VOLATILE = [
    r'"run_id"', r"run-\d+-[0-9a-f]+-[0-9a-f]+",
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", r"\d{8}T\d{6}Z",
    r"\bp?pid\b",
    r"경과 \d", r"elapsed", r"\d+(\.\d+)?\s*(초|ms)\b", r"started_at", r"finished_at", r"duration",
    r"remedy-net-(url|image|container|kex)-[^ ]*\.json",
    r"(전용백신|Dedicated Cleaner) \d+\.\d+\.\d+",
    r"(룰|rules) \d{4}\.\d{2}\.\d{2}(\.\d+)?",
    r"받은 양 [\d.]+ MiB",
]
SIDE = re.compile(r"(?<=[/_\\-])[ab](?=[-/._\\])")
SWAPS = (("/a/", "/b/"), ("-a-", "-b-"), ("-a.", "-b."))


def pairs(root):
    files = set()
    for d, _, fs in os.walk(root):
        for f in fs:
            files.add(os.path.join(d, f).replace(os.sep, "/"))
    out = []
    for p in sorted(files):
        for a, b in SWAPS:
            if a in p:
                q = p.replace(a, b, 1)
                if q in files:
                    out.append((p, q))
                    break
        else:
            head, base = p.rsplit("/", 1)
            if base.startswith("a-") and f"{head}/b-{base[2:]}" in files:
                out.append((p, f"{head}/b-{base[2:]}"))
    return out


def lines_of(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [SIDE.sub("<S>", x) for x in fh.read().splitlines()]


def compare(roots, volatile):
    vol = re.compile("|".join(f"(?:{v})" for v in volatile))
    n, bad, where = 0, collections.Counter(), {}
    for root in roots:
        for a, b in pairs(root):
            n += 1
            for x in difflib.unified_diff(lines_of(a), lines_of(b), lineterm="", n=0):
                if x.startswith(("---", "+++", "@@")) or vol.search(x):
                    continue
                k = x[:170]
                bad[k] += 1
                where.setdefault(k, os.path.relpath(a, root))
    return n, bad, where


def report(n, bad, where, top):
    print(f"짝 {n} · 휘발 칸 밖 다른 줄 {sum(bad.values())} (종류 {len(bad)})")
    for k, c in bad.most_common(top):
        print(f"{c:4d} {k}\n       {where[k]}")


def selftest():
    """음성 대조 — 휘발 칸 · 짝 표지만 다른 짝은 0, 일부러 다른 한 줄은 잡히는가."""
    ok = True
    with tempfile.TemporaryDirectory() as t:
        def put(rel, text):
            p = os.path.join(t, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        same = ("ESTsecurity 전용백신 {v} · 룰 {r}\n결과 폴더 : /out/{s}-x/20261210T011634Z\n"
                "\"run_id\": \"run-1796819624-004e-{h}\",\n검사 완료 : 흔적 0건 · 위협 0건\n"
                "base64 f0VM/a/xyz 같은 줄\n점검 중 — 컨테이너 API 11회 · 받은 양 {m} MiB\n")
        put("cases/c1/a-rule.txt", same.format(v="1.34.0", r="2026.12.06", s="a", h="119786ac", m="24.5"))
        put("cases/c1/b-rule.txt", same.format(v="1.35.0", r="2026.12.10.2", s="b", h="32ca0fa8", m="24.7"))
        n, bad, _ = compare([t], VOLATILE)
        if n != 1 or bad:
            print(f"selftest 실패 — 휘발 칸만 다른 짝이 차이를 냈다: 짝 {n} · {dict(bad)}")
            ok = False
        put("N1-a-x.txt", "검사 완료 : 흔적 1건 · 위협 1건\n같은 줄\n")
        put("N1-b-x.txt", "검사 완료 : 흔적 2건 · 위협 1건\n같은 줄\n")
        n, bad, _ = compare([t], VOLATILE)
        want = {"-검사 완료 : 흔적 1건 · 위협 1건", "+검사 완료 : 흔적 2건 · 위협 1건"}
        if n != 2 or set(bad) != want:
            print(f"selftest 실패 — 일부러 다른 한 줄을 잡지 못했다: 짝 {n} · {dict(bad)}")
            ok = False
        put("only-a.txt", "짝 없음\n")
        if compare([os.path.join(t, "nosuch")], VOLATILE)[0] != 0:
            print("selftest 실패 — 없는 폴더에서 짝을 셌다")
            ok = False
    print("selftest " + ("통과 — 휘발 칸만 다른 짝 0 · 일부러 다른 한 줄을 잡음" if ok else "실패"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="rc 묶음 A/B 짝의 원문 대조(머리말 참조)")
    ap.add_argument("roots", nargs="*")
    ap.add_argument("--mask", action="append", default=[], help="휘발 칸에 더할 정규식(되풀이)")
    ap.add_argument("--top", type=int, default=40, help="찍을 줄 종류 수")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.roots:
        ap.print_usage(sys.stderr)
        return 2
    for r in a.roots:
        if not os.path.isdir(r):
            print(f"폴더가 아니다: {r}", file=sys.stderr)
            return 2
    n, bad, where = compare(a.roots, VOLATILE + a.mask)
    report(n, bad, where, a.top)
    if n == 0:
        print("짝이 하나도 없다 — A/B 단계의 폴더인지 본다", file=sys.stderr)
        return 2
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
