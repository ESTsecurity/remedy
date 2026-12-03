"""Supermicro 공지 페이지의 표를 `gen.py` 가 읽는 TSV 로 정리한다.

입력: 공지 페이지의 표(<table>)를 위에서부터 한 행에 한 줄로 옮긴 TSV — 탭으로 가른 `표 번호 · 행 번호 · 표 제목 · 칸…`.
      표 0 은 CVE 표라 건너뛴다. 이 TSV 를 만드는 스크립트는 없다(2026-12-03 은 브라우저에서 페이지의 표를 읽어 만들었다).
출력: `table · section · product · fixed` 머리 줄 + 한 보드 한 줄(탭으로 가름 · 줄 끝 LF). 표의 첫 행이 'BIOS … with the Fix'
      머리면 그 첫 칸이 section 이다(아니면 `(no header)`). 칸이 둘이 아닌 행은 ODD 로 찍고 넣지 않는다 — 찍히면 공지 원문을
      보고 가린다.

쓰는 법: python3 clean.py <행 TSV> <출력 TSV>   (Windows 는 `python -I -X utf8`)
"""
import sys, collections

src, dst = sys.argv[1], sys.argv[2]
rows = [l.split('\t') for l in open(src, encoding='utf-8').read().split('\n') if l]
by = collections.OrderedDict()
for r in rows:
    by.setdefault(int(r[0]), []).append(r[3:])

out = []
odd = []
for ti, rs in by.items():
    if ti == 0:
        continue  # CVE table
    first = rs[0]
    if len(first) >= 2 and first[1].lower().startswith('bios') and first[1].lower().endswith('with the fix'):
        section, body = first[0], rs[1:]
    else:
        section, body = '(no header)', rs
    for c in body:
        if len(c) != 2:
            odd.append((ti, section, c))
            continue
        out.append((ti, section, c[0], c[1]))

with open(dst, 'w', encoding='utf-8', newline='\n') as f:
    f.write('table\tsection\tproduct\tfixed\n')
    for t in out:
        f.write('\t'.join(map(str, t)) + '\n')

ver = sum(1 for t in out if t[3] != 'By request')
req = sum(1 for t in out if t[3] == 'By request')
print('rows', len(out), 'version', ver, 'by_request', req, 'odd', len(odd))
for o in odd:
    print('ODD', o)
sections = collections.Counter((t[0], t[1]) for t in out)
for (ti, s), n in sections.items():
    print(ti, s, n)
vals = collections.Counter(t[3] for t in out)
print(sorted(vals.items()))
