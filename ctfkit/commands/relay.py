"""ctfkit relay: 원격 서버와 주고받는 바이트를 그대로 기록하는 중계기.

  relay host.ctf.io:1337                    127.0.0.1:31338 로 접속하면 host.ctf.io:1337 로 넘기고 기록
  relay 127.0.0.1:8000 --port 9000 --out wire.jsonl

풀이 스크립트·nc·curl 의 접속 주소만 127.0.0.1:<port> 로 바꾸면 된다. 보낸 것과 받은 것이 시간과 함께
wire.jsonl 에 남고, `ctfkit replay` 가 이것을 요청 → / ← 응답 그림으로 그린다.
- 바이트를 바꾸지 않는다. https 는 암호화된 채로 지나가므로 내용은 볼 수 없다 (http 로 접속하는 문제에 쓴다).
- 127.0.0.1 에만 연다.
"""

import os

from ctfkit.registry import TransformError
from ctfkit.wire import Relay

GUI_HINTS = {
    "relay": {
        "label": "통신 기록 중계기",
        "order": 8,
        "group": "시작",
        "desc": "원격 서버 앞에 두고, 주고받은 요청·응답을 wire.jsonl 에 기록합니다. replay 로 그림을 그립니다.",
        "actions": {},
        "fields": {
            "target": {"label": "서버 (host:port)"},
            "port": {"label": "내 쪽 포트"},
            "out": {"label": "기록 파일"},
        },
    },
}

DEFAULT_PORT = 31338


def parse_target(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise TransformError(f"서버는 host:port 로 적습니다: {text}")
    return host.strip("[]"), int(port)


def register(subparsers):
    p = subparsers.add_parser("relay", help="원격 서버 앞에 두는 통신 기록 중계기 (요청·응답을 wire.jsonl 에, replay 로 그림)")
    p.add_argument("target", help="서버 host:port")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"내 쪽 포트 (기본 {DEFAULT_PORT})")
    p.add_argument("--out", default="wire.jsonl", help="기록 파일 (기본 wire.jsonl, 있으면 이어 씀)")
    p.add_argument("--once", action="store_true", help="접속 한 번만 받고 끝낸다")
    p.set_defaults(func=_run)


def _run(args):
    target = parse_target(args.target)
    try:
        relay = Relay(target, args.out, args.port)
    except OSError as e:
        raise TransformError(f"포트 {args.port} 를 열 수 없습니다: {e}") from e
    print(f"중계: 127.0.0.1:{relay.port} → {target[0]}:{target[1]}", flush=True)
    print(f"접속: nc 127.0.0.1 {relay.port}   (curl http://127.0.0.1:{relay.port}/ , 스크립트의 주소도 이것으로)", flush=True)
    print(f"기록: {os.path.abspath(args.out)}   그림: ctfkit replay --wire {args.out}   (끝내기: Ctrl+C)", flush=True)
    try:
        relay.serve_forever(once=args.once)
    except KeyboardInterrupt:
        pass
    finally:
        relay.stop()
    return 0
