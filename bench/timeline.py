"""에이전트가 문제를 푼 과정을 층계(왕복)마다 그린다: ctfkit 없음(A)과 있음(B)을 한 그림에.

위: 누적 비용 계단. 계단 하나가 왕복 하나이고, 높이가 그 왕복에 든 비용이다.
아래: 층계마다 무엇을 했는지 (탐색, 파일 읽기, 스크립트 작성, 실행, ctfkit start, 답 ...). ✕ 는 오류가 난 호출.

agent.py 가 기록한 steps(명령 내용 없이 종류·오류·비용만)를 쓴다. 문제·조건마다 비용이 중앙값인 실행을 고른다.

  python bench/timeline.py --list
  python bench/timeline.py --problem rsa-src                    # docs/timeline-rsa-src.svg
  python bench/timeline.py --problem rsa-src --out my.svg
"""

import argparse
import json
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
RESULTS = ROOT / "bench" / "agent_results.jsonl"

SERIES = {"A": ("ctfkit 없음", "#f47230"), "B": ("ctfkit 있음", "#257de0")}   # 범주 색 1·2 (팔레트 검증된 순서)
TEXT, TEXT2, GRID, CHIP, SURFACE = "#191919", "#666666", "#e6e6e6", "#f3f3f3", "#ffffff"
ABBR = {"ctfkit start": "start", "ctfkit": "ctfkit", "요약 읽기": "요약", "환경 찾기": "환경", "스크립트 작성": "작성",
        "실행": "실행", "파일 읽기": "읽기", "탐색": "탐색", "기타": "기타", "답": "답"}
COL, LEFT, RIGHT, TOP, PLOT_H, LANE_H = 66, 92, 230, 92, 250, 30
MIN_PLOT = 640   # 층계가 적어도 제목·설명이 잘리지 않는 그림 폭


def load(path: Path = RESULTS) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def pick(rows: list[dict], problem: str, condition: str) -> dict | None:
    """그 문제·조건의 유효한 실행 중 비용이 중앙값인 것 (층계 기록이 있는 것만)."""
    runs = sorted((r for r in rows if r.get("problem") == problem and r.get("condition") == condition
                   and r.get("valid") and r.get("steps")), key=lambda r: r.get("cost_usd") or 0)
    return runs[(len(runs) - 1) // 2] if runs else None


def chip_text(acts: list[str]) -> str:
    """층계 칸에 들어갈 짧은 글자: 같은 일이 여러 번이면 ×n, 종류가 셋 이상이면 앞 둘 + …"""
    names = []
    for a in acts:
        short = ABBR.get(a, a)
        if names and names[-1][0] == short:
            names[-1][1] += 1
        else:
            names.append([short, 1])
    parts = [n + (f"×{k}" if k > 1 else "") for n, k in names]
    return "+".join(parts[:2]) + ("…" if len(parts) > 2 else "")


def _money(x: float) -> str:
    return f"${x:.3f}"


def _tick(v: float) -> str:
    return "$" + (f"{v:.4f}".rstrip("0").rstrip(".") or "0")


def render(runs: dict, title: str) -> str:
    """runs: {"A": row, "B": row} (없는 조건은 빼도 됨) → SVG 글자."""
    conds = [c for c in ("A", "B") if runs.get(c)]
    n = max(len(runs[c]["steps"]) for c in conds)
    top = max(sum(s["cost"] for s in runs[c]["steps"]) for c in conds) or 1
    ymax = _nice(top)
    col = max(COL, MIN_PLOT // n)
    width = LEFT + col * n + RIGHT
    lanes_y = TOP + PLOT_H + 46
    height = lanes_y + LANE_H * len(conds) + 64

    def x(i):    # i 번째 층계의 오른쪽 끝 (0 = 시작)
        return LEFT + col * i

    def y(v):
        return TOP + PLOT_H - PLOT_H * v / ymax

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
           f'font-family="-apple-system, \'Segoe UI\', \'Malgun Gothic\', \'Apple SD Gothic Neo\', sans-serif" role="img" '
           f'aria-label="{escape(title)}">',
           f'<rect width="{width}" height="{height}" fill="{SURFACE}"/>',
           f'<text x="{LEFT}" y="30" font-size="17" font-weight="600" fill="{TEXT}">{escape(title)}</text>',
           f'<text x="{LEFT}" y="52" font-size="12" fill="{TEXT2}">계단 하나 = 에이전트의 왕복 하나, 높이 = 그 왕복의 비용. '
           f'아래 칸은 층계마다 한 일 (✕ 오류). 같은 문제·모델, 조건마다 비용이 중앙값인 실행.</text>']
    # 범례
    lx = LEFT
    for c in conds:
        name, color = SERIES[c]
        out.append(f'<rect x="{lx}" y="64" width="14" height="4" rx="2" fill="{color}"/>'
                   f'<text x="{lx + 20}" y="70" font-size="12" fill="{TEXT}">{name}</text>')
        lx += 20 + 12 * len(name) + 24
    # 눈금
    for k in range(5):
        v = ymax * k / 4
        out.append(f'<line x1="{LEFT}" x2="{x(n)}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="{GRID}" stroke-width="1"/>'
                   f'<text x="{LEFT - 8}" y="{y(v) + 4:.1f}" font-size="11" fill="{TEXT2}" text-anchor="end">{_tick(v)}</text>')
    for i in range(1, n + 1):
        out.append(f'<text x="{x(i) - col / 2:.1f}" y="{TOP + PLOT_H + 18}" font-size="11" fill="{TEXT2}" '
                   f'text-anchor="middle">{i}</text>')
    out.append(f'<text x="{x(n)}" y="{TOP + PLOT_H + 34}" font-size="11" fill="{TEXT2}" text-anchor="end">층계 (왕복) →</text>')
    out.append(f'<text x="{LEFT - 8}" y="{TOP - 12}" font-size="11" fill="{TEXT2}" text-anchor="end">누적 비용</text>')

    # 계단과 점
    ends = []
    for c in conds:
        name, color = SERIES[c]
        row, total, pts = runs[c], 0.0, [f"{x(0)},{y(0):.1f}"]
        marks = []
        for i, s in enumerate(row["steps"], 1):
            before, total = total, total + s["cost"]
            pts += [f"{x(i - 1)},{y(total):.1f}", f"{x(i)},{y(total):.1f}"]
            tip = (f'{name} {i}층계: ' + ", ".join(a + (" (오류)" if e else "") for a, e in zip(s["acts"], s["errors"]))
                   + f' — {_money(s["cost"])} (누적 {_money(total)})')
            cx, cy = x(i - 1), y(total)
            if any(s["errors"]):
                marks.append(f'<g><title>{escape(tip)}</title><circle cx="{cx}" cy="{cy:.1f}" r="9" fill="{SURFACE}" '
                             f'stroke="{color}" stroke-width="2"/><text x="{cx}" y="{cy + 4:.1f}" font-size="11" '
                             f'font-weight="700" fill="{TEXT}" text-anchor="middle">✕</text></g>')
            else:
                marks.append(f'<g><title>{escape(tip)}</title><circle cx="{cx}" cy="{cy:.1f}" r="12" fill="transparent"/>'
                             f'<circle cx="{cx}" cy="{cy:.1f}" r="5" fill="{color}" stroke="{SURFACE}" stroke-width="2"/></g>')
        out.append(f'<polyline points="{" ".join(pts)}" fill="none" stroke="{color}" stroke-width="2.5" '
                   f'stroke-linejoin="round"/>')
        out += marks
        errs = sum(any(s["errors"]) for s in row["steps"])
        ends.append([y(total), [f'{name}: {len(row["steps"])}층계, {_money(total)}',
                                ("풀었음" if row.get("solved") else "못 풂") + (f", 오류 {errs}번" if errs else "")],
                     x(len(row["steps"])), color])
    # 끝 글자 (겹치지 않게 위아래로 벌림)
    ends.sort(key=lambda e: e[0])
    for k in range(1, len(ends)):
        ends[k][0] = max(ends[k][0], ends[k - 1][0] + 36)
    for ey, lines, ex, color in ends:
        out.append(f'<line x1="{ex}" x2="{x(n) + 10}" y1="{ey:.1f}" y2="{ey:.1f}" stroke="{color}" stroke-width="1" '
                   f'stroke-dasharray="2 3"/>')
        out.append(f'<text x="{x(n) + 16}" y="{ey + 4:.1f}" font-size="12" font-weight="600" fill="{TEXT}">'
                   f'{escape(lines[0])}</text><text x="{x(n) + 16}" y="{ey + 20:.1f}" font-size="11" fill="{TEXT2}">'
                   f'{escape(lines[1])}</text>')

    # 층계마다 한 일
    out.append(f'<text x="{LEFT}" y="{lanes_y - 10}" font-size="12" font-weight="600" fill="{TEXT}">층계마다 한 일</text>')
    for k, c in enumerate(conds):
        name, color = SERIES[c]
        ly = lanes_y + LANE_H * k
        out.append(f'<rect x="{LEFT - 84}" y="{ly + 9}" width="4" height="12" rx="2" fill="{color}"/>'
                   f'<text x="{LEFT - 76}" y="{ly + 19}" font-size="11" fill="{TEXT}">{name}</text>')
        for i, s in enumerate(runs[c]["steps"]):
            err = any(s["errors"])
            label = ("✕ " if err else "") + chip_text(s["acts"])
            tip = f'{name} {i + 1}층계: ' + ", ".join(a + (" (오류)" if e else "") for a, e in zip(s["acts"], s["errors"]))
            stroke = f' stroke="{TEXT}" stroke-width="1.5"' if err else ""
            out.append(f'<g><title>{escape(tip)}</title><rect x="{x(i) + 2}" y="{ly + 3}" width="{col - 4}" height="{LANE_H - 6}" '
                       f'rx="4" fill="{CHIP}"{stroke}/><text x="{x(i) + col / 2:.1f}" y="{ly + 19}" font-size="11" '
                       f'fill="{TEXT}" text-anchor="middle">{escape(label)}</text></g>')
    foot = height - 32
    out.append(f'<text x="{LEFT}" y="{foot}" font-size="11" fill="{TEXT2}">탐색=ls·file·strings 등, 읽기=cat·Read, '
               f'작성=스크립트 쓰기, 실행=python, 환경=python 위치 찾기, 요약=AGENTS.md 읽기, 답=도구 없이 답함</text>'
               f'<text x="{LEFT}" y="{foot + 16}" font-size="11" fill="{TEXT2}">출처: bench/agent_results.jsonl '
               f'(bench/timeline.py 로 다시 그림)</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def _nice(v: float) -> float:
    """v 이상인 보기 좋은 눈금 끝값 (1·2·2.5·5 × 10^k)."""
    import math

    exp = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if m * exp >= v:
            return m * exp
    return 10 * exp


def available(rows: list[dict]) -> list[tuple[str, str, int, int]]:
    """층계 기록이 있는 (문제, 제목, A 실행 수, B 실행 수)."""
    seen = {}
    for r in rows:
        if r.get("steps") and r.get("valid"):
            item = seen.setdefault(r["problem"], [r.get("title") or r["problem"], 0, 0])
            item[1 if r["condition"] == "A" else 2] += 1
    return [(p, t, a, b) for p, (t, a, b) in seen.items()]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--problem", help="문제 id (--list 로 확인)")
    ap.add_argument("--title", help="그림 제목 (기본: 문제 id·제목)")
    ap.add_argument("--out", help="SVG 경로 (기본 docs/timeline-<문제>.svg)")
    ap.add_argument("--results", default=str(RESULTS))
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)
    rows = load(Path(args.results))
    if args.list or not args.problem:
        found = available(rows)
        if not found:
            print("층계 기록(steps)이 있는 실행이 없습니다. bench/agent.py 로 새로 재면 기록됩니다.")
            return 1
        for p, t, a, b in found:
            print(f"{p:<16} A {a}회 · B {b}회  {t}")
        return 0
    runs = {c: pick(rows, args.problem, c) for c in ("A", "B")}
    if not any(runs.values()):
        print(f"{args.problem}: 층계 기록이 있는 유효한 실행이 없습니다.", file=sys.stderr)
        return 1
    any_row = next(r for r in runs.values() if r)
    name = any_row.get("title")
    if not name:   # 모의 문제는 기록에 제목이 없다
        from bench.agent import PROBLEMS

        name = f"모의 문제 '{PROBLEMS[args.problem][0]}'" if args.problem in PROBLEMS else args.problem
    title = args.title or f"에이전트가 문제를 푼 층계: {name}"
    out = Path(args.out) if args.out else ROOT / "docs" / f"timeline-{args.problem}.svg"
    out.write_text(render(runs, title), encoding="utf-8")
    print(f"그림: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
