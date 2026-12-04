"""replay.html 의 ▶ 재생 장면을 GIF 로 (README 용).

    python bench/replay_gif.py docs/replay-nc-quiz-B.html docs/replay-nc-quiz-B.gif

헤드리스 Chrome(또는 Edge)으로 단계마다 화면을 찍어 이어 붙인다. 각 단계는 "점이 화살표 위를 지나는 중" 과
"도착" 두 장이다. 찍는 쪽에서 화면을 바꾸지 않고, 페이지의 재생과 같은 규칙(줄을 차례로 보임)을 주소의 #k,p 로 고정할 뿐이다.
Pillow 가 필요하다 (pip install ".[image]").
"""
from __future__ import annotations

import argparse
import io
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FRAME_JS = """
<style>.arrow.now .dot{opacity:1;animation:none;left:calc(var(--a) + (var(--b) - var(--a)) * var(--p))}
#play{visibility:hidden}</style>
<script>
(function(){
  const m=location.hash.match(/^#(\\d+),([\\d.]+)$/); if(!m) return;
  const k=+m[1], p=+m[2];
  const rows=[...document.querySelectorAll('main > .row, main > .note, main > details.row')];
  rows.forEach((r,i)=>{ if(i>=k) r.classList.add('hid'); });
  const cur=rows[k-1]; const a=cur && cur.querySelector('.arrow');
  if(a && p<1){ a.classList.add('now'); a.style.setProperty('--p', p); }
})();
</script>
"""


def browser() -> str:
    for c in (os.environ.get("CHROME"), shutil.which("chrome"), shutil.which("google-chrome"), shutil.which("chromium"),
              r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"):
        if c and os.path.exists(c):
            return c
    raise SystemExit("헤드리스 Chrome/Edge 를 찾지 못했습니다 (CHROME 환경 변수로 경로 지정)")


def shoot(exe: str, page: Path, frag: str, out: Path, size: tuple[int, int]) -> None:
    url = page.resolve().as_uri() + "#" + frag
    subprocess.run([exe, "--headless", "--disable-gpu", "--hide-scrollbars", f"--window-size={size[0]},{size[1]}",
                    "--virtual-time-budget=800", f"--screenshot={out}", url],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("html")
    ap.add_argument("out")
    ap.add_argument("--size", default="1300x1090")
    a = ap.parse_args()
    from PIL import Image

    size = tuple(int(x) for x in a.size.split("x"))
    text = Path(a.html).read_text(encoding="utf-8")
    rows = text.count('<div class="row">') + text.count('<details class="row">') + text.count('<div class="note')
    # 접힌 묶음 안의 줄까지 세므로 페이지의 줄 수보다 크다. 넘는 단계는 화면이 같아 아래에서 건너뛴다
    exe = browser()
    frames: list[tuple[Image.Image, int]] = []
    with tempfile.TemporaryDirectory(prefix="ctfkit-gif-") as tmp:
        page = Path(tmp) / "page.html"
        page.write_text(text.replace("</body>", FRAME_JS + "</body>"), encoding="utf-8")
        last = None
        for k in range(0, rows + 1):
            for p, ms in ((0.5, 260), (1.0, 520)) if k else ((1.0, 1400),):
                shot = Path(tmp) / f"{k}-{p}.png"
                shoot(exe, page, f"{k},{p}", shot, size)
                img = Image.open(shot).convert("RGB")
                if last is not None and list(img.getdata()) == list(last.getdata()):
                    continue   # 접힌 줄 등으로 화면이 바뀌지 않으면 건너뜀
                frames.append((img, ms))
                last = img
            print(f"\r단계 {k}/{rows}", end="", flush=True)
    if not frames:
        raise SystemExit("찍힌 화면이 없습니다")
    frames[-1] = (frames[-1][0], 4000)
    small = [f.resize((f.width * 3 // 4, f.height * 3 // 4), Image.LANCZOS) for f, _ in frames]
    pal = [f.quantize(colors=96, method=Image.Quantize.MEDIANCUT) for f in small]
    buf = io.BytesIO()
    pal[0].save(buf, "GIF", save_all=True, append_images=pal[1:], duration=[ms for _, ms in frames], loop=0, optimize=True)
    Path(a.out).write_bytes(buf.getvalue())
    print(f"\n{a.out}: 프레임 {len(frames)}개, {len(buf.getvalue()) // 1024}KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
