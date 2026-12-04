"""제외 판단의 건전성 검사 (퍼징): 약점을 심은 RSA 문제를 무작위로 많이 만들어, ctfkit 이 정답 공격을 지운 적이 있는지 센다.

ctfkit 의 '제외' 는 "이 공격은 코드상 성립하지 않는다" 는 주장이다. 틀린 제외는 정답 경로를 지우므로 가장 비싼 실수다.
출제 모드(ctfkit/maker.py)는 약점과 정답을 알고 문제를 만든다. 그 문제를 판단 규칙(brief.analyze_source)과
값 공격(brief.try_rsa)에 넣어 다음을 센다.

  틀린 제외   심은 약점의 공격이 '제외' 에 들어간 문제 수 (0 이어야 한다)
  자동 풀이   start 와 같은 값 공격으로 플래그가 나온 문제 수
  지어낸 플래그  약점 없는 대조군에서 플래그를 냈거나, 다른 플래그를 낸 수 (0 이어야 한다)
  지운 공격 수  문제당 '제외' 줄 수 (많을수록 에이전트가 덜 헤맨다)

  python bench/soundness.py               # 약점마다 200문제 (몇 분)
  python bench/soundness.py --n 50 --write  # bench/SOUNDNESS.md 갱신
"""

import argparse
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import os  # noqa: E402
import tempfile  # noqa: E402

from ctfkit import brief, maker  # noqa: E402
from ctfkit.commands import triage  # noqa: E402

_TMP = tempfile.mkdtemp(prefix="ctfkit-soundness-")
_PATTERN = triage.compile_pattern(None)

REPORT = ROOT / "bench" / "SOUNDNESS.md"


def check(problem: maker.Problem) -> dict:
    # 판단 함수를 직접 부르지 않고 start 와 같은 길(파일로 쓰고 triage 로 분석)로 본다. 직접 부르면
    # 파일을 소스로 알아보는 단계(한글이 든 소스를 '알 수 없음' 으로 본 버그)를 건너뛴다
    path = os.path.join(_TMP, "chall.py")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(problem.source)
    sb = triage.analyze(path, _PATTERN, use_external=False).brief
    excluded = [v.attack for v in sb.excluded] if sb else []
    wrong = [a for a in excluded if a == problem.attack]
    if problem.server and not problem.web and "nc 접속 클라이언트" in excluded:
        wrong.append("nc 접속 클라이언트")   # 입력을 받는 서버인데 '입력이 없다' 고 했다
    found, plain = None, None
    if not problem.server:   # 서버 문제는 값으로 풀 수 없다 (접속해서 푼다)
        store, origins = {}, {}
        brief.merge_values(store, origins, brief.extract_values(problem.output), "output.txt")
        _, plain = brief.try_rsa(store, sb.e if sb else None)
        found = plain is not None and problem.flag.encode() in plain
    return {"weak": problem.weak, "variant": problem.variant, "excluded": excluded, "wrong": wrong, "unread": sb is None,
            "false_exclusion": bool(wrong), "solved": found, "fabricated": plain is not None and not found}


def run(n: int, seed: int = 0, only=None) -> list[dict]:
    rows = []
    for weak in only or maker.WEAKNESSES:
        for i in range(n):
            rows.append(check(maker.make_problem(weak, seed * 1_000_000 + i)))
    return rows


def render(rows: list[dict], n: int, seconds: float) -> str:
    total = len(rows)
    false_ex = [r for r in rows if r["false_exclusion"]]
    fabricated = [r for r in rows if r["fabricated"]]
    lines = ["# 제외 판단의 건전성 검사 (퍼징)", "",
             "`python bench/soundness.py --write` 가 만든 파일입니다. 출제 모드(`ctfkit make`)로 약점을 심은 RSA·AES 문제를 만들어 start 와 같은 길(파일로 쓰고 분석)로 넣고,",
             "ctfkit 이 **심은 약점의 공격을 '제외' 로 지운 적이 있는지** 셉니다. 틀린 제외는 정답 경로를 지우는 실수입니다.", "",
             f"- 문제 {total}개 (약점 {len({r['weak'] for r in rows})}종 × {n}, 소스 모양을 무작위로 바꿈), {seconds:.0f}초",
             f"- **틀린 제외: {len(false_ex)} / {sum(r['weak'] != 'none' for r in rows)}** (약점 있는 문제 중. 입력을 받는 서버에서 'nc 접속' 을 지운 것도 셈)",
             f"- **지어낸 플래그: {len(fabricated)} / {total}**",
             f"- **소스로 알아보지 못한 문제: {sum(r['unread'] for r in rows)} / {total}** (분석을 건너뛰면 틀리지도 돕지도 않는다)", "",
             "| 약점 | 공격 | 문제 | 틀린 제외 | 자동 풀이 | 문제당 지운 공격 |", "| --- | --- | --- | --- | --- | --- |"]
    by = defaultdict(list)
    for r in rows:
        by[r["weak"]].append(r)
    for weak, group in by.items():
        attack = maker.WEAKNESSES[weak][0] or "(대조군: 약점 없음)"
        solved = sum(bool(r["solved"]) for r in group)
        cell = "- (서버 문제)" if group[0]["solved"] is None else f"{solved} ({solved * 100 // len(group)}%)"
        lines.append(f"| {weak} | {attack} | {len(group)} | {sum(r['false_exclusion'] for r in group)} | "
                     f"{cell} | {sum(len(r['excluded']) for r in group) / len(group):.1f} |")
    lines += ["", "## 소스 모양별", "", "| 약점 | 소스 모양 | 문제 | 틀린 제외 | 자동 풀이 |", "| --- | --- | --- | --- | --- |"]
    by_variant = defaultdict(list)
    for r in rows:
        by_variant[(r["weak"], r["variant"])].append(r)
    for (weak, variant), group in sorted(by_variant.items()):
        wrong = sorted({w for r in group for w in r["wrong"]})
        lines.append(f"| {weak} | {variant} | {len(group)} | {sum(r['false_exclusion'] for r in group)}"
                     + (f" ({', '.join(wrong)})" if wrong else "") + " | "
                     + ("-" if group[0]["solved"] is None else str(sum(bool(r['solved']) for r in group))) + " |")
    lines += ["", "## 읽는 법", "",
              "- 대조군(none)은 풀리면 안 됩니다. '자동 풀이' 가 0 이고 '지운 공격' 이 많을수록 좋습니다 (헛걸음을 많이 막음).",
              "- 약점 있는 문제의 '틀린 제외' 는 0 이어야 합니다. 0 이 아니면 그 소스 모양을 `bench/soundness.py` 출력에서 찾아 고칩니다.",
              "- 이 검사는 생성기가 만드는 모양만 봅니다. 생성기에 없는 모양(다른 라이브러리, 다른 언어)의 건전성은 보장하지 않습니다.",
              "- 자동 풀이가 100% 가 아닌 약점은 ctfkit 이 값으로 직접 해 보는 범위(시험 나눗셈 2^16, 페르마 2^16회 등) 밖인 경우입니다."]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n", type=int, default=200, help="약점마다 만들 문제 수 (기본 200)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--write", action="store_true", help="bench/SOUNDNESS.md 갱신")
    ap.add_argument("--only", help="쉼표로 구분한 약점만 (예: ecb-oracle,padding-oracle,cbc-flip)")
    args = ap.parse_args(argv)
    start = time.time()
    rows = run(args.n, args.seed, args.only.split(",") if args.only else None)
    text = render(rows, args.n, time.time() - start)
    for r in rows:
        if r["false_exclusion"] or r["fabricated"]:
            print(f"!! {r['weak']} / {r['variant']}: 틀린 제외 {r['wrong']} 풀이 {r['solved']}")
    print(text)
    if args.write:
        REPORT.write_text(text, encoding="utf-8")
        print(f"갱신: {REPORT}")
    return 1 if any(r["false_exclusion"] or r["fabricated"] for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
