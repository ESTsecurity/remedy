"""바탕(git 커밋)과 작업 트리의 한글 문자열 리터럴(이스케이프를 푼 글)을 파일마다 다중집합으로 견준다.
새 파일 · 지운 파일은 빈 쪽으로 센다. 두 쪽에 다 없는 파일 · 없는 저장소 · 없는 바탕 커밋은 종료 2 로 멈춘다.
사용: python -I -X utf8 ko-literals.py <저장소> <바탕 커밋> <파일...>"""
import collections
import re
import subprocess
import sys

HANGUL = re.compile("[\u1100-\u11ff\u3130-\u318f\ua960-\ua97f\uac00-\ud7a3\ud7b0-\ud7ff]")


def unescape(raw):
    out, i = [], 0
    while i < len(raw):
        c = raw[i]
        if c != "\\" or i + 1 == len(raw):
            out.append(c)
            i += 1
            continue
        e = raw[i + 1]
        i += 2
        if e == "n":
            out.append("\n")
        elif e == "t":
            out.append("\t")
        elif e == "r":
            out.append("\r")
        elif e == "0":
            out.append("\0")
        elif e in "\\'\"":
            out.append(e)
        elif e == "u":
            close = raw.index("}", i)
            out.append(chr(int(raw[i + 1:close].replace("_", ""), 16)))
            i = close + 1
        elif e == "x":
            out.append(chr(int(raw[i:i + 2], 16)))
            i += 2
        elif e in "\n\r":
            while i < len(raw) and raw[i].isspace():
                i += 1
        else:
            out.append("\\" + e)
    return "".join(out)


def literals(src):
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        nx = src[i + 1] if i + 1 < n else ""
        if c == "/" and nx == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nx == "*":
            depth = 0
            while i < n:
                if src.startswith("/*", i):
                    depth += 1
                    i += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    i += 2
                    if depth == 0:
                        break
                else:
                    i += 1
        elif c == '"':
            j = i + 1
            while src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append(unescape(src[i + 1:j]))
            i = j + 1
        elif c == "'" and nx == "\\":
            j = i + 3
            while src[j] != "'":
                j += 1
            i = j + 1
        elif c == "'" and i + 2 < n and src[i + 2] == "'":
            i += 3
        elif c.isalnum() or c == "_":
            j = i
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            word = src[i:j]
            h = 0
            while j + h < n and src[j + h] == "#":
                h += 1
            if word in ("r", "br") and j + h < n and src[j + h] == '"':
                close = src.index('"' + "#" * h, j + h + 1)
                out.append(src[j + h + 1:close])
                i = close + 1 + h
            else:
                i = j
        else:
            i += 1
    return [s for s in out if HANGUL.search(s)]


def stop(message):
    print(message, file=sys.stderr)
    sys.exit(2)


repo, base, files = sys.argv[1], sys.argv[2], sys.argv[3:]
known = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", f"{base}^{{commit}}"], capture_output=True)
if known.returncode != 0:
    stop(f"저장소 '{repo}' 에서 바탕 커밋 '{base}' 를 찾지 못했다: {known.stderr.decode('utf-8', 'replace').strip()}")
total = 0
for f in files:
    shown = subprocess.run(["git", "-C", repo, "show", f"{base}:{f}"], capture_output=True, check=False)
    old = shown.stdout.decode("utf-8") if shown.returncode == 0 else None
    try:
        new = open(f"{repo}/{f}", encoding="utf-8").read()
    except FileNotFoundError:
        new = None
    if old is None and new is None:
        stop(f"{f}: 바탕에도 작업 트리에도 없다 — {shown.stderr.decode('utf-8', 'replace').strip()}")
    old, new = old or "", new or ""
    a, b = collections.Counter(literals(old)), collections.Counter(literals(new))
    gone, came = a - b, b - a
    print(f"== {f}: 바탕 {sum(a.values())} · 지금 {sum(b.values())} · 빠짐 {sum(gone.values())} · 새로 {sum(came.values())}")
    for s, k in sorted(gone.items()):
        print(f"  - x{k} {s!r}")
    for s, k in sorted(came.items()):
        print(f"  + x{k} {s!r}")
    total += sum(gone.values()) + sum(came.values())
print("diff-total", total)
