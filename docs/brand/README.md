# 로고 · 배너의 원본

remedy 의 로고 · 배너 원본은 이 폴더에 둔다. 배포하는 그림은 쓰는 자리에 있고, 이 폴더의 스크립트가 원본에서 바이트
그대로 다시 짓는다.

## 파일

| 파일 | 무엇 |
|---|---|
| [`logo-sheet.png`](logo-sheet.png) | 로고 시트 원본(2400x1792) — 위에 가로형 GitHub 배너, 아래에 아이콘 다크 · 화이트. 한국어 꼬리표 글이 함께 있다. 받은 시안을 RGB 로 무손실 다시 저장했다 — 받은 것의 알파는 모두 불투명이었고, 메타데이터 청크(출처 기록 포함)는 다시 저장하며 뺐다(픽셀은 같다) |
| [`social-preview.png`](social-preview.png) | GitHub 소셜 미리보기(1280x640) — README 배너를 로고 바탕 가운데에 놓은 것. 저장소 안에 쓰는 자리가 없어 여기 둔다 |
| [`make-brand-assets.py`](make-brand-assets.py) | 시트에서 배포하는 그림 셋을 짓는다. 기본은 `--check`(지어서 견주기만 · 시트에 메타데이터 청크가 없는지도 본다), `--write` 는 바이트가 다른 것만 덮어쓴다, `--import <받은 시트>` 는 받은 시안을 시트로 넣는다. 종료 코드는 0 같음 · 1 다름 · 2 사용법 · 오류. Pillow 가 필요하다 |

```bash
python -X utf8 docs/brand/make-brand-assets.py            # --check
python -X utf8 docs/brand/make-brand-assets.py --write
python -X utf8 docs/brand/make-brand-assets.py --import <받은 시트>
```

바이트 같음은 Pillow 11.3.0 에서 쟀다 — 판이 다르면 그림이 같아 보여도 `--check` 가 다름을 낼 수 있다.

## 쓰이는 자리

| 자리 | 파일 | 짓는 길 |
|---|---|---|
| README 네 벌의 머리 | [`docs/images/readme-banner.png`](../images/readme-banner.png)(1280x394 · 256색) | 스크립트 |
| 실행 파일 아이콘 | [`crates/remedy-cli/res/remedy.ico`](../../crates/remedy-cli/res/remedy.ico)(다크 아이콘 · 16 ~ 256 열 크기) | 스크립트. [`build.rs`](../../crates/remedy-cli/build.rs) 가 묶는다 — Windows 빌드에만. 실행 파일에 들므로 아이콘을 바꾸면 엔진 출시에 실린다 |
| GitHub 소셜 미리보기 | 저장소 Settings 의 *Social preview* | 스크립트가 [`social-preview.png`](social-preview.png) 를 짓는다. API 가 없어 조직 Owner 가 브라우저로 올린다. 올린 뒤의 확인은 아래 차례 5 |
| 메뉴 첫 화면의 콘솔 배너 | [`crates/remedy-cli/src/banner.rs`](../../crates/remedy-cli/src/banner.rs) | 손으로. R 모노그램의 칸과 256색 번호는 로고에서 손으로 옮긴 것이다 — 로고의 색 · 꼴을 바꾸면 손으로 고친다 |
| README 첫 화면 그림 | [`docs/images/screens/ko/menu.svg`](../images/screens/ko/menu.svg) · [`en/menu.svg`](../images/screens/en/menu.svg)(README 네 벌이 나눠 쓴다) | 손으로 고치지 않는다 — 콘솔 배너가 든 화면이라, `banner.rs` 를 고친 엔진을 공개하면 생성물 걸음이 다시 그린다([`개발-안내.md`](../개발-안내.md#룰만-바뀐-출시--모아-내기) *공개 뒤 — 생성물*) |

화이트 아이콘은 시트에만 있고 지금 쓰는 곳이 없다 — 스크립트도 짓지 않는다.

조직 아바타(ESTsecurity)는 여러 부서가 함께 쓰는 조직 설정이라 이 폴더 밖이다 — remedy 가 정하지 않는다.

## 로고를 바꾸는 차례

1. 받은 시안을 `--import <받은 시트>` 로 넣는다 — 메타데이터 청크가 빠진다. 8비트 sRGB PNG 로 받는다 — 바꾸면 그림이
   달라지는 시안(16비트 · 색 · 방향 청크 · 투명한 칸)이면 시트를 그대로 두고 멈춘다. 넣기 전에 시안
   그림에 호스트명 · 경로 · 사용자명이 없는지 눈으로 본다(`cargo xtask leaks` 는 그림 픽셀과 압축된 청크를 읽지 못한다).
   스크립트는 배너와 다크 아이콘을 시트의 정해진 자리(`BANNER_SEARCH` · `DARK_ICON_SEARCH`)에서 찾는다 — 배치가 바뀌면
   그 값을 고친다.
2. `--write` 로 세 파일을 다시 짓는다.
3. `--check` 가 종료 0 인지 본다.
4. 결과물을 눈으로 본다 — README 머리 · 소셜 미리보기 · 실행 파일 아이콘. 아이콘은 Windows 에서 `remedy-cli` 를 지어
   탐색기에서 `remedy.exe` 를 작은 · 큰 아이콘으로 본다.
5. 소셜 미리보기를 Settings 에 다시 올리고, GitHub 이 내주는 그림이 `social-preview.png` 와 같은 바이트인지 견준다.

   ```bash
   url=$(gh api graphql -f query='{repository(owner:"ESTsecurity",name:"remedy"){openGraphImageUrl}}' --jq .data.repository.openGraphImageUrl)
   curl -sL "$url" | cmp - docs/brand/social-preview.png && echo 같음
   ```

6. 로고의 색 · 꼴이 바뀌었으면 `banner.rs` 도 손으로 고친다.

받는 사람에게 보이는 때는 자리마다 다르다.

- README 머리 그림 — main 에 병합한 때.
- 소셜 미리보기 — Settings 에 올린 때.
- 실행 파일 아이콘(`remedy.ico`) · `banner.rs` — `crates/` 라 엔진 변경이다([`ci/version-check.sh`](../../ci/version-check.sh)
  의 `ENGINE_PATHS`). 다음 `v` 출시에 실린다. 룰만 바뀐 출시는 지난 공개본의 실행 파일을 그대로 실어서, 그때까지 받는
  사람에게는 그대로다([`개발-안내.md`](../개발-안내.md#버전-번호) *버전 번호*).
- README 첫 화면 그림(`menu.svg`) — 그 엔진을 공개한 뒤 생성물 걸음이 바꾼다.

엔진 버전은 출시 때 따로 올린다 — 로고를 바꾸는 변경에서 올리지 않는다.
