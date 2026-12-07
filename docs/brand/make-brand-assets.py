"""remedy 로고 시트에서 배포하는 그림 셋을 짓는다 — README 머리 배너 · 실행 파일 아이콘 · GitHub 소셜 미리보기.

쓰는 법: python -X utf8 docs/brand/make-brand-assets.py [--check | --write | --import <받은 시트>]
  --check (기본)         메모리에 지어 저장소의 세 파일과 바이트로 견주고, 시트에 IHDR · IDAT · IEND 밖의 청크
                         (메타데이터)가 없는지 본다.
  --write                세 파일 가운데 바이트가 다른 것만 덮어쓴다 — 같으면 쓰지 않아 수정 시각이 그대로다
                         (remedy.ico 는 build.rs 의 rerun-if-changed 가 본다).
  --import <받은 시트>   받은 8비트 PNG 시안을 RGB 로 바꿔 시트에 무손실로 저장한다 — 글 · 메타데이터 청크(C2PA 등)가
                         빠진다. 바꾸면 그림이 달라지는 시안(16비트 · 보이는 색 · 방향을 바꾸는 청크 iCCP · gAMA ·
                         cHRM · eXIf · 투명한 칸)은 시트를 그대로 두고 멈춘다.

종료 코드:
  0  같음(--check) · 마침(--write · --import)
  1  다름 — --check 에서만 나온다
  2  사용법 · 오류 — 시트가 없음 · 읽지 못함 · PNG 가 아님 · 검색 자리에서 로고를 찾지 못함 · 바꾸면 그림이 달라지는
     시안(16비트 · 색 · 방향 청크 · 투명한 칸) · 읽기 쓰기 실패.
     사유는 stderr 에 찍는다.

입력은 docs/brand/logo-sheet.png 하나다. 경로는 이 파일의 자리에서 저장소 뿌리를 잡는다 — 어느 폴더에서 불러도 같다.
콘솔 배너(crates/remedy-cli/src/banner.rs)는 짓지 않는다 — 손으로 옮긴 것이다.

Pillow 가 필요하다(pip install Pillow). 바이트 같음은 Pillow 11.3.0 에서 쟀다 — 판이 다르면 크기 줄임 · 색 줄임 ·
PNG 압축이 달라져 그림이 같아 보여도 --check 가 다름을 낼 수 있다.
"""
import hashlib
import io
import struct
import sys
import traceback
from pathlib import Path

try:
    from PIL import Image, ImageChops, ImageDraw, ImageFilter
except ImportError:
    print("Pillow 가 필요하다 — pip install Pillow", file=sys.stderr)
    sys.exit(2)

USAGE = "쓰는 법: python -X utf8 docs/brand/make-brand-assets.py [--check | --write | --import <받은 시트>]"

ROOT = Path(__file__).resolve().parents[2]
SHEET = ROOT / "docs" / "brand" / "logo-sheet.png"
README_BANNER = ROOT / "docs" / "images" / "readme-banner.png"
ICON = ROOT / "crates" / "remedy-cli" / "res" / "remedy.ico"
SOCIAL = ROOT / "docs" / "brand" / "social-preview.png"

BANNER_SEARCH = (60, 150, 2340, 960)  # 시트 위의 가로형 배너를 찾는 자리
DARK_ICON_SEARCH = (240, 1025, 1060, 1720)  # 시트 아래 왼쪽의 다크 아이콘을 찾는 자리
# 화이트 아이콘(시트 아래 오른쪽)은 지금 쓰는 곳이 없어 짓지 않는다.
DARK = 45  # 이 밝기 아래를 로고 바탕으로 본다 — 배너 위 회색 꼬리표 글은 80 안팎이라 빠진다
PAPER = 246  # 이 밝기 이상을 아이콘 모서리 밖의 종이로 본다
README_WIDTH = 1280
ICON_SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
SOCIAL_SIZE = (1280, 640)
PANEL = (26, 27, 31)  # 로고 바탕색 — 소셜 미리보기에서 배너 위아래의 빈 곳을 채운다

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PIXEL_CHUNKS = ("IHDR", "IDAT", "IEND")  # 시트에 남기는 청크 — 그 밖은 메타데이터로 본다
# 보이는 색 · 방향을 바꾸는 청크 — 짓는 길은 날 픽셀만 쓰므로, 이것이 든 시안을 들이면 보던 그림과 달라진다.
APPEARANCE_CHUNKS = ("iCCP", "gAMA", "cHRM", "eXIf")
IHDR_BIT_DEPTH = 24  # PNG 바이트에서 IHDR 비트 깊이의 자리 — 시그니처 8 · 길이 4 · 이름 4 · 폭 4 · 높이 4 다음
SHEET_COMPRESS = 9  # 시트를 저장하는 zlib 수준 — 지금 시트가 이 값으로 저장됐다


class Fail(Exception):
    """사유를 stderr 에 찍고 종료 2 로 끝낼 오류."""


def rel(path):
    """저장소 안이면 뿌리에서의 경로, 밖이면 받은 그대로."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def read_bytes(path, what):
    if not path.is_file():
        raise Fail(f"{what}가 없다: {rel(path)}")
    return path.read_bytes()


def open_image(path, what):
    """그림을 다 읽어 연다 — 파일을 쥐지 않는다. 없거나 읽지 못하면 Fail."""
    data = read_bytes(path, what)
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Image.UnidentifiedImageError as e:
        raise Fail(f"{what}를 읽지 못한다: {rel(path)} — 그림 파일로 알아보지 못했다") from e
    except (OSError, SyntaxError, ValueError, Image.DecompressionBombError) as e:
        raise Fail(f"{what}를 읽지 못한다: {rel(path)} — {e}") from e
    return img


def png_chunk_names(data, what):
    """PNG 바이트의 청크 이름 — 처음 나온 차례로 한 번씩. PNG 가 아니거나 잘렸으면 Fail."""
    if not data.startswith(PNG_SIGNATURE):
        raise Fail(f"{what}가 PNG 가 아니다 — 파일 머리가 PNG 시그니처가 아니다")
    names, pos = [], len(PNG_SIGNATURE)
    while pos < len(data):
        if len(data) - pos < 12:
            raise Fail(f"{what}의 PNG 청크가 잘렸다(바이트 {pos})")
        length, kind = struct.unpack_from(">I4s", data, pos)
        pos += 12 + length  # 길이 4 · 이름 4 · 내용 · CRC 4
        if pos > len(data):
            raise Fail(f"{what}의 PNG 청크가 잘렸다(바이트 {pos})")
        name = kind.decode("latin-1")
        if name not in names:
            names.append(name)
    return names


def bbox_where(gray, name, region, test):
    """region(x0, y0, x1, y1) 안에서 test(밝기) 가 참인 픽셀의 경계 — 시트 좌표로. 하나도 없으면 Fail."""
    x0, y0 = region[0], region[1]
    b = gray.crop(region).point(lambda v: 255 if test(v) else 0).getbbox()
    if b is None:
        raise Fail(f"시트의 {name} {region} 에서 로고를 찾지 못했다 — 배치가 바뀌었으면 그 값을 고친다")
    return (b[0] + x0, b[1] + y0, b[2] + x0, b[3] + y0)


def png_bytes(img):
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return buf.getvalue()


def quantize256(img):
    return img.quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)


def readme_banner(sheet, gray):
    """가로형 배너(어두운 사각형)를 1280 폭으로 줄여 256색으로."""
    banner = sheet.crop(bbox_where(gray, "BANNER_SEARCH", BANNER_SEARCH, lambda v: v < DARK))
    w = README_WIDTH
    small = banner.resize((w, round(banner.height * w / banner.width)), Image.Resampling.LANCZOS)
    return png_bytes(quantize256(small))


def dark_icon(sheet, gray):
    """다크 아이콘을 정사각형으로 잘라 모서리 밖(종이)을 투명으로 — .ico 열 크기."""
    box = bbox_where(gray, "DARK_ICON_SEARCH", DARK_ICON_SEARCH, lambda v: v < DARK)
    side = max(box[2] - box[0], box[3] - box[1])
    cx, cy = (box[0] + box[2]) // 2, (box[1] + box[3]) // 2
    sq = (cx - side // 2, cy - side // 2, cx - side // 2 + side, cy - side // 2 + side)
    rgb = sheet.crop(sq)
    lum = rgb.convert("L").point(lambda v: 255 if v >= PAPER else 0)
    for corner in [(0, 0), (side - 1, 0), (0, side - 1), (side - 1, side - 1)]:
        if lum.getpixel(corner) == 255:
            ImageDraw.floodfill(lum, corner, 128)
    outside = lum.point(lambda v: 255 if v == 128 else 0)
    # 경계의 흐린 픽셀이 어두운 바탕에서 흰 테로 보이지 않게 바깥을 1픽셀 넓힌다.
    outside = outside.filter(ImageFilter.MaxFilter(3))
    alpha = ImageChops.invert(outside).filter(ImageFilter.GaussianBlur(0.6))
    rgba = rgb.convert("RGBA")
    rgba.putalpha(alpha)
    buf = io.BytesIO()
    rgba.resize((512, 512), Image.Resampling.LANCZOS).save(buf, "ICO", sizes=[(s, s) for s in ICON_SIZES])
    return buf.getvalue()


def social_preview(readme_png):
    """README 배너를 1280x640 로고 바탕의 세로 가운데에 놓아 256색으로."""
    readme = Image.open(io.BytesIO(readme_png)).convert("RGB")
    social = Image.new("RGB", SOCIAL_SIZE, PANEL)
    social.paste(readme, (0, (SOCIAL_SIZE[1] - readme.height) // 2))
    return png_bytes(quantize256(social))


def build():
    sheet = open_image(SHEET, "시트").convert("RGB")
    gray = sheet.convert("L")
    readme = readme_banner(sheet, gray)
    return {README_BANNER: readme, ICON: dark_icon(sheet, gray), SOCIAL: social_preview(readme)}


def describe(data):
    return f"{len(data):,} 바이트 · sha256 {hashlib.sha256(data).hexdigest()[:16]}"


def sheet_is_clean():
    """시트에 IHDR · IDAT · IEND 밖의 청크가 없으면 참 — 찍은 줄은 --check 의 한 줄이다."""
    names = png_chunk_names(read_bytes(SHEET, "시트"), "시트")
    extra = [n for n in names if n not in PIXEL_CHUNKS]
    if extra:
        print(f"다름  {rel(SHEET)}  시트에 메타데이터 청크 {' · '.join(extra)} — --import 로 다시 넣는다")
        return False
    print(f"청크  {rel(SHEET)}  {' · '.join(names)}")
    return True


def check(built):
    same = True
    for path, data in built.items():
        have = path.read_bytes() if path.is_file() else None
        if have == data:
            print(f"같음  {rel(path)}  {describe(data)}")
            continue
        same = False
        now = describe(have) if have is not None else "없음"
        print(f"다름  {rel(path)}  지은 것 {describe(data)} / 저장소 {now}")
    if not sheet_is_clean():
        same = False
    return 0 if same else 1


def write_if_changed(path, data):
    """바이트가 같으면 쓰지 않는다 — 수정 시각을 갈지 않는다."""
    if path.is_file() and path.read_bytes() == data:
        print(f"같음 — 쓰지 않음  {rel(path)}  {describe(data)}")
        return
    path.write_bytes(data)
    print(f"썼다  {rel(path)}  {describe(data)}")


def write(built):
    for path, data in built.items():
        write_if_changed(path, data)
    return 0


def has_clear_pixel(img):
    """알파(또는 투명색)가 있고 255 가 아닌 픽셀이 하나라도 있는가."""
    if not img.has_transparency_data:
        return False
    return img.convert("RGBA").getchannel("A").getextrema()[0] < 255


def import_sheet(src):
    """받은 시안을 RGB 로 바꿔 시트에 무손실로 저장한다 — 픽셀만 남고 글 · 메타데이터 청크는 빠진다."""
    raw = read_bytes(src, "받은 시트")
    names = png_chunk_names(raw, "받은 시트")
    keep = f"{rel(SHEET)} 는 그대로 두었다"
    if names[0] != "IHDR":
        raise Fail(f"받은 시트의 첫 청크가 IHDR 가 아니다 — {keep}")
    if raw[IHDR_BIT_DEPTH] > 8:
        raise Fail(f"받은 시트가 {raw[IHDR_BIT_DEPTH]}비트다 — 8비트로 줄이면 그림이 바뀐다. 8비트 PNG 로 받는다 — {keep}")
    shown = [n for n in names if n in APPEARANCE_CHUNKS]
    if shown:
        raise Fail(f"받은 시트에 보이는 색 · 방향을 바꾸는 청크 {' · '.join(shown)} 가 있다 — 빼면 보던 그림과 달라진다. "
                   f"sRGB 로 내보낸 PNG 로 받는다 — {keep}")
    got = open_image(src, "받은 시트")
    if has_clear_pixel(got):
        raise Fail(f"투명한 칸이 있어 RGB 로 바꾸면 그림이 바뀐다 — {keep}")
    rgb = got.convert("RGB")
    rgb.info.clear()  # ICC 프로필 · 투명색 같은 칸을 옮기지 않는다 — IHDR · IDAT · IEND 만 쓴다
    buf = io.BytesIO()
    rgb.save(buf, "PNG", compress_level=SHEET_COMPRESS)
    data = buf.getvalue()
    if Image.open(io.BytesIO(data)).convert("RGB").tobytes() != rgb.tobytes():
        raise Fail(f"다시 저장한 그림의 픽셀이 받은 그림과 다르다 — {keep}")
    print(f"픽셀  받은 그림과 저장한 그림의 RGB 가 같다({rgb.width}x{rgb.height})")
    write_if_changed(SHEET, data)
    print(f"청크  {rel(SHEET)}  {' · '.join(png_chunk_names(data, '시트'))}")
    print("다음  --write 로 결과물 셋을 다시 짓고, --check 가 종료 0 인지 본다")
    return 0


def main(argv):
    args = argv or ["--check"]
    importing = len(args) == 2 and args[0] == "--import" and not args[1].startswith("--")
    if not importing and args not in (["--check"], ["--write"]):
        print(USAGE, file=sys.stderr)
        return 2
    try:
        if importing:
            return import_sheet(Path(args[1]))
        built = build()
        return write(built) if args == ["--write"] else check(built)
    except (Fail, OSError) as e:
        print(f"오류: {e}", file=sys.stderr)
    except Exception:  # 1 은 '다름' 만 뜻한다 — 뜻밖의 예외도 2 로 낸다
        traceback.print_exc()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
