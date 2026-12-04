"""ctfkit similar: 이 문제 본 적 있음. 소스 구조가 닮은 예전 문제와, 그 문제와 달라진 줄을 보여 준다.

  similar chall.py                        예전에 start 한 문제 중 닮은 것 (기록: ~/.ctfkit/history.jsonl)
  similar old/chall.py --add --note "페르마"   예전에 푼 문제를 직접 기록에 더하기 (메모와 함께)

start 는 소스를 볼 때마다 자동으로 기록하고 찾는다. 변수 이름·숫자는 지우고 비교하므로 이름만 바꾼 문제도 찾는다.
'닮음' 은 구조가 닮았다는 뜻이지 같은 약점이라는 뜻이 아니다. 그래서 달라진 줄(출제자가 바꾼 곳일 수 있음)을 함께 보여 준다.
"""

import os

from ctfkit import similar
from ctfkit.registry import TransformError

GUI_HINTS = {
    "similar": {
        "label": "본 적 있는 문제",
        "order": 6,
        "group": "시작",
        "desc": "소스 구조가 닮은 예전 문제와, 그 문제와 달라진 줄을 보여 줍니다.",
        "actions": {},
        "fields": {
            "file": {"label": "소스 파일", "kind": "file"},
            "add": {"label": "기록에 더하기"},
            "note": {"label": "메모 (어떻게 풀었는지)"},
            "top": {"label": "보여 줄 개수"},
        },
    },
}


def register(subparsers):
    p = subparsers.add_parser("similar", help="이 문제 본 적 있음: 소스 구조가 닮은 예전 문제와 달라진 줄")
    p.add_argument("file", help="소스 파일")
    p.add_argument("--add", action="store_true", help="찾지 않고 이 파일을 기록에 더한다 (예전에 푼 문제)")
    p.add_argument("--note", default="", help="--add 와 함께: 어떻게 풀었는지 메모")
    p.add_argument("--top", type=int, default=5, help="보여 줄 개수 (기본 5)")
    p.set_defaults(func=_run)


def _run(args):
    try:
        with open(args.file, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        raise TransformError(f"파일을 읽을 수 없습니다: {e}") from e
    if similar.history_path() is None:
        raise TransformError("기록이 꺼져 있습니다 (CTFKIT_HISTORY=none)")
    fp = similar.fingerprint(text)
    if not fp:
        raise TransformError(f"소스가 너무 짧아 비교할 수 없습니다 (토큰 {similar.MIN_TOKENS}개 미만)")
    name = os.path.basename(args.file)
    if args.add:
        similar.record(os.path.dirname(os.path.abspath(args.file)), name, fp, "직접 기록", args.note, source=args.file)
        print(f"기록했습니다: {name} → {similar.history_path()}")
        return 0
    found = similar.search(fp, similar.load(), top=args.top, skip=None)
    found = [(s, row) for s, row in found if os.path.abspath(row.get("path") or "") != os.path.abspath(args.file)]
    if not found:
        print(f"닮은 문제 없음 ({similar.SHOW * 100:.0f}% 이상, 기록 {len(similar.load())}개 중)")
        return 1
    for score, row in found:
        print(similar.describe(score, row))
        for n, line in similar.changed_lines(text, row.get("path", "")):
            print(f"  달라진 줄 L{n}: {line}")
    return 0
