"""rc 묶음 A/B 짝의 원문 대조 — 지난 공개본(a)과 이번 판(b)이 남긴 짝 파일을 줄마다 견주고, 휘발 값만 가린 뒤 남은 차이를 모은다.

rc 묶음(`linux/rc-bundle.sh` · `host/Invoke-RcBundle.ps1`)의 A/B 단계가 판정하는 칸은 그 머리말에 있다(종료 코드 짝 · net-ab 는
두 OS 모두 화면 · JSON 차이 · 리눅스는 sudo-ab 의 트리 차이와 ab-installs 의 빈 결과 JSON 도). 그 밖의 화면 · JSON 차이는 사람이
본다(`docs/개발-안내.md` *출시 검증*).
이 도구는 그 '사람이 볼 차이' 를 짝마다 모아 센다. 2026-12-09 · 12-10 출시에서 리눅스 321짝 · Windows 226짝을 쟀다(세션에서
쓰던 일회용 판을 옮긴 것). 2026-12-21 에 휘발 꼴이 든 줄을 통째로 빼던 것을 값만 가리게 바꿨다 — 그 전 판은 1.39.2 의 diff 줄을
모두(리눅스 1,932 · Windows 524) 버렸고, 일부러 심은 차이(트리의 소유자 · 권한 · 요청 간격 · JSON 의 mtime)도 놓쳤다.

사용:
    python -I -X utf8 testbed/harness/host/ab-pairs.py [--mask <정규식>]... [--top <수>] <결과 폴더>...
    python -I -X utf8 testbed/harness/host/ab-pairs.py --selftest

  <결과 폴더> 는 A/B 단계의 폴더(예: `rc-1.35.0/linux/ab-installs` · `rc-…/windows/outside`) — 여럿을 한 번에 준다.
  --mask 는 더 가릴 값의 정규식(되풀이 · 맞은 자리를 `<M>` 으로 바꾼다) — 엔진 출시면 두 판의 문자열(예: `1\\.3[45]\\.0` —
  JSON 의 판 칸까지 가린다).

짝 — 폴더 안의 파일 이름이 한 자리만 다른 둘: `/a/`↔`/b/` · `-a-`↔`-b-` · `-a.`↔`-b.` · 이름 머리 `a-`↔`b-`.
짝 표지 — 내용 안의 `/a/` · `-a-` · `_a.` 같은 자리(앞이 `/` `_` `\\` `-` · 뒤가 `-` `/` `.` `_` `\\`)의 a 와 b 를 **양쪽 모두** `<S>` 로
  바꾼 뒤 견준다. 한쪽만 바꾸면 base64 · 해시 속의 `/a/` 가 거짓 차이가 된다(2026-12-09 에 밟음).
휘발 값 — 이 꼴의 **값만** 표지로 바꾼다(줄은 남아 나머지 칸을 견준다): 실행 번호(`run-…` · `"run_id"`) · 결과 기록의 시각 칸
  (`created` · `collected_at` · `start_time` · `started_at` · `finished_at` · 화면의 `시작 시각` · `Started`) · 압축 시각
  (`YYYYMMDDTHHMMSSZ` — 결과 폴더 · 파일 이름) · remedy-net 결과 파일 이름의 꼬리 · pid · ppid · 걸린 시간(`경과 N초` ·
  `Ns elapsed`) · 프로그램 판 머리(`전용백신 X.Y.Z` · `Dedicated Cleaner X.Y.Z`) · 룰셋 판(`룰 YYYY.MM.DD[.N]` · `rules …`).
  그 밖의 시각(파일의 `mtime` 등) · 수(요청 간격 · 권한 · 크기)는 가리지 않는다. 룰마다의 판 줄(`(evilai-locust 0.2.1)`)도
  가리지 않는다 — 룰만 바뀐 출시에서 그 줄이 나오는지 사람이 본다.
진행 박동 — 시점마다 찍혀 줄 수부터 회차마다 다른 줄만 **통째로** 뺀다: 엔진의 `검사 중 · …` · `Scanning · …`, remedy-net 의
  `점검 중 — …` · `checking — …`(ASCII 화면이면 ` · ` 가 ` | `, `—` 가 `-`).

출력 — `짝 N · 휘발 칸 밖 다른 줄 M (종류 K)` 다음에 많은 차례로 줄(가린 뒤의 꼴)과 그 줄이 처음 나온 a 쪽 파일.
종료 코드 — 0 = 휘발 칸 밖 차이 없음 · 1 = 남은 차이가 있다(의도한 줄인지 사람이 정한다) · 2 = 인자 오류 · 짝이 하나도 없다.
"""
import argparse
import collections
import difflib
import os
import re
import sys
import tempfile

# (꼴, 바꿀 글) — 차례대로 양쪽 줄에 건다. 결과 파일 이름의 꼬리는 압축 시각보다 먼저 가린다.
VOLATILE = [
    (r"(remedy-net-(?:url|image|container|kex)-)\d{8}T\d{6}Z-[0-9a-f]+(\.json)", r"\1<T>-<H>\2"),
    (r'("run_id": *")[^"]*', r"\1<RUN>"),
    (r"run-\d+-[0-9a-f]+-[0-9a-f]+", "<RUN>"),
    (r'("(?:created|collected_at|start_time|started_at|finished_at)": *")[^"]*', r"\1<T>"),
    (r"((?:시작 시각|Started) *: *)\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", r"\1<T>"),
    (r"\d{8}T\d{6}Z", "<T>"),
    (r'("p?pid": *)\d+', r"\1<N>"),
    (r"경과 \d+초", "경과 <N>초"),
    (r"\d+s elapsed", "<N>s elapsed"),
    (r"(전용백신|Dedicated Cleaner) \d+\.\d+\.\d+", r"\1 <V>"),
    (r"(룰|rules) \d{4}\.\d{2}\.\d{2}(?:\.\d+)?", r"\1 <R>"),
]
HEARTBEAT = re.compile(r"^\s*(?:(?:검사 중|Scanning)(?: · | \| )|(?:점검 중|checking) [—-] )")
SIDE = re.compile(r"(?<=[/_\\-])[ab](?=[-/._\\])")
SWAPS = (("/a/", "/b/"), ("-a-", "-b-"), ("-a.", "-b."))


def masks_of(extra=()):
    return [(re.compile(p), r) for p, r in VOLATILE] + [(re.compile(p), "<M>") for p in extra]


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


def norm(x, masks):
    """한 줄의 휘발 값을 가리고 짝 표지를 바꾼다 — 진행 박동 줄이면 None."""
    if HEARTBEAT.match(x):
        return None
    for p, r in masks:
        x = p.sub(r, x)
    return SIDE.sub("<S>", x)


def lines_of(path, masks):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [y for y in (norm(x, masks) for x in fh.read().splitlines()) if y is not None]


def compare(roots, masks):
    n, bad, where = 0, collections.Counter(), {}
    for root in roots:
        for a, b in pairs(root):
            n += 1
            for x in difflib.unified_diff(lines_of(a, masks), lines_of(b, masks), lineterm="", n=0):
                if x.startswith(("---", "+++", "@@")):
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
    """음성 대조 — 휘발 값 · 짝 표지 · 진행 박동만 다른 짝은 0, 일부러 다른 줄은 모두 잡히는가."""
    ok = True
    masks = masks_of()
    with tempfile.TemporaryDirectory() as t:
        def put(rel, text):
            p = os.path.join(t, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        same = ("ESTsecurity 전용백신 {v} · 룰 {r}\n결과 폴더 : /out/{s}-x/{c}\n"
                "\"run_id\": \"run-1796819624-004e-{h}\",\n"
                "\"created\": \"{i}\", \"collected_at\": \"{i}\", \"start_time\": \"{i}\",\n"
                "\"started_at\": \"{i}.123Z\", \"finished_at\": \"{i}.456Z\", \"pid\": {p}, \"ppid\": {p},\n"
                "시작 시각  : {u} UTC\nStarted    : {u} UTC\n"
                "결과 파일: remedy-net-url-{c}-{h}.json\n검사 완료 : 흔적 0건 · 위협 0건 · 경과 {p}초 · {p}s elapsed\n"
                "base64 f0VM/a/xyz 같은 줄\n")
        put("cases/c1/a-rule.txt", same.format(v="1.34.0", r="2026.12.06", s="a", h="119786ac", c="20261210T011634Z",
                                               i="2026-12-10T01:16:34Z", u="2026-12-10 01:16:34", p=78)
            + "검사 중 · 파일 검사 · 경과 5초\n점검 중 — 컨테이너 API 11회 · 받은 양 24.5 MiB\n")
        put("cases/c1/b-rule.txt", same.format(v="1.35.0", r="2026.12.10.2", s="b", h="32ca0fa8", c="20261210T011702Z",
                                               i="2026-12-10T01:17:02Z", u="2026-12-10 01:17:02", p=88)
            + "Scanning | file | 5s elapsed\n점검 중 - 컨테이너 API 11회 | 받은 양 24.7 MiB\nchecking — received 1.0 MiB\n")
        n, bad, _ = compare([t], masks)
        if n != 1 or bad:
            print(f"selftest 실패 — 휘발 값 · 진행 박동만 다른 짝이 차이를 냈다: 짝 {n} · {dict(bad)}")
            ok = False
        # 심은 차이 — 지난 판은 이 줄들을 휘발 꼴로 보고 통째로 버렸다(2026-12-21 · 1.39.2 의 실측 꼴).
        planted = [
            ("alice 600 20261219T130405Z/remedy-net/remedy-net-url-20261219T130405Z-cf79f3b988167115.json",
             "root 644 20261219T130448Z/remedy-net/remedy-net-url-20261219T130448Z-17c9f2f2f35034a8.json"),
            ("점검 시작: URL 1개 — 요청은 2초 간격, URL 하나에 10초까지",
             "점검 시작: URL 1개 — 요청은 3초 간격, URL 하나에 10초까지"),
            ('      "mtime": "2026-12-19T12:54:31Z",', '      "mtime": "2026-12-19T12:54:39Z",'),
            ('  "blob": "TWFu3ms+ZGF0YQ==",', '  "blob": "TWFu3ms+ZGF0YR==",'),
        ]
        put("N1-a-x.txt", "".join(a + "\n같은 줄\n" for a, _ in planted))
        put("N1-b-x.txt", "".join(b + "\n같은 줄\n" for _, b in planted))
        n, bad, _ = compare([t], masks)
        want = {"-" + norm(a, masks) for a, _ in planted} | {"+" + norm(b, masks) for _, b in planted}
        if n != 2 or set(bad) != want:
            print(f"selftest 실패 — 심은 차이를 잡지 못했거나 다른 줄을 냈다: 짝 {n} · 못 잡음 {sorted(want - set(bad))}"
                  f" · 더 냄 {sorted(set(bad) - want)}")
            ok = False
        if compare([os.path.join(t, "nosuch")], masks)[0] != 0:
            print("selftest 실패 — 없는 폴더에서 짝을 셌다")
            ok = False
    print("selftest " + ("통과 — 휘발 값 · 진행 박동만 다른 짝 0 · 심은 줄 넷(트리의 소유자와 권한 · 요청 간격 · JSON mtime · "
                         "base64 줄)을 모두 잡음" if ok else "실패"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="rc 묶음 A/B 짝의 원문 대조(머리말 참조)")
    ap.add_argument("roots", nargs="*")
    ap.add_argument("--mask", action="append", default=[], help="더 가릴 값의 정규식(되풀이)")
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
    n, bad, where = compare(a.roots, masks_of(a.mask))
    report(n, bad, where, a.top)
    if n == 0:
        print("짝이 하나도 없다 — A/B 단계의 폴더인지 본다", file=sys.stderr)
        return 2
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
