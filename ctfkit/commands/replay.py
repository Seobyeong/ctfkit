"""ctfkit replay: 문제 풀이 과정을 시퀀스 다이어그램(HTML 한 파일)으로 그린다.

  replay stream.jsonl                      에이전트 기록 (claude -p --output-format stream-json, 또는 세션 기록 .jsonl)
  replay stream.jsonl --wire wire.jsonl    + 서버와 주고받은 바이트 (ctfkit relay / serve 가 남긴 기록)
  replay RUN_DIR                           폴더 안의 stream.jsonl·wire.jsonl 을 찾아 씀
  replay --wire serve-log/wire.jsonl       통신 기록만 (사람이 nc·curl 로 푼 것)

세 칸(에이전트 | 로컬 | 서버)에 요청 → 과 ← 응답을 화살표로 그린다. 화살표를 누르면 실제 내용(명령, 바이트, hex)이 펼쳐진다.
"""

import os

from ctfkit import replay
from ctfkit.registry import TransformError

GUI_HINTS = {
    "replay": {
        "label": "풀이 과정 그림",
        "order": 96,
        "group": "작업",
        "desc": "에이전트 기록과 통신 기록을 합쳐 요청·응답 시퀀스 다이어그램(HTML)을 만듭니다.",
        "actions": {},
        "fields": {
            "log": {"label": "에이전트 기록 또는 폴더", "kind": "file"},
            "wire": {"label": "통신 기록 (wire.jsonl)", "kind": "file"},
            "out": {"label": "만들 HTML"},
        },
    },
}


def register(subparsers):
    p = subparsers.add_parser("replay", help="풀이 과정을 요청·응답 시퀀스 다이어그램(HTML)으로 그리기")
    p.add_argument("log", nargs="?", help="에이전트 기록(stream.jsonl·세션 .jsonl) 또는 그 폴더")
    p.add_argument("--wire", action="append", default=[], help="통신 기록 wire.jsonl (여러 번 줄 수 있음)")
    p.add_argument("--out", help="만들 HTML (기본: 기록 옆 replay.html)")
    p.add_argument("--title", help="제목")
    p.set_defaults(func=_run)


def _run(args):
    log, wires = args.log, list(args.wire)
    if log and os.path.isdir(log):
        folder = log
        log = os.path.join(folder, "stream.jsonl") if os.path.isfile(os.path.join(folder, "stream.jsonl")) else None
        if not wires and os.path.isfile(os.path.join(folder, "wire.jsonl")):
            wires = [os.path.join(folder, "wire.jsonl")]
        if log is None and not wires:
            raise TransformError(f"폴더에 stream.jsonl·wire.jsonl 이 없습니다: {folder}")
    if not log and not wires:
        raise TransformError("에이전트 기록이나 --wire 중 하나는 있어야 합니다")
    for path in [log, *wires]:
        if path and not os.path.isfile(path):
            raise TransformError(f"파일이 없습니다: {path}")
    story = replay.build(log, wires)
    if not story.calls and not story.loose:
        raise TransformError("그릴 것이 없습니다 (도구 호출도 통신도 없음). 기록 형식을 확인하세요")
    base = os.path.dirname(os.path.abspath(log or wires[0]))
    out = args.out or os.path.join(base, "replay.html")
    title = args.title or f"풀이 과정 — {os.path.basename(base)}"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(replay.render(story, title))
    sends = sum(1 for c in story.calls for m in c.msgs if m.ev == "send") + sum(1 for m in story.loose if m.ev == "send")
    print(f"그림: {out}  (도구 호출 {len(story.calls)}, 보낸 요청 {sends})")
    return 0
