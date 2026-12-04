"""ctfkit serve: 서버 문제의 프로그램을 내 컴퓨터에 띄운다 (socat 처럼, 표준 라이브러리만).

  serve chall                       접속마다 ./chall 을 새로 실행해 입출력을 소켓에 잇는다 (127.0.0.1:31337)
  serve prob.py --port 1337         파이썬 서버 스크립트 (input/print 로 대화하는 것)
  serve chall --flag 'DH{test}'     가짜 플래그를 flag·flag.txt 로 둔다 (없을 때만, 끝나면 지움)

서버가 필요한 문제를 원격 서버 없이 연습하고, 풀이 스크립트를 로컬에서 먼저 맞춰 보려는 것이다.
- 127.0.0.1 에만 연다 (밖에서 접속할 수 없음).
- 접속마다 주고받은 내용을 serve-log/ 에 남긴다 (>>> 보낸 것, <<< 받은 것). 무엇이 오갔는지 다시 볼 수 있다.
  같은 내용을 시간과 함께 serve-log/wire.jsonl 에도 남긴다 → `ctfkit replay --wire serve-log/wire.jsonl` 로 그림.
- 윈도우에서 리눅스 실행 파일(ELF)은 WSL 로 실행한다 (wsl 이 있어야 함).
공격을 대신 하지 않는다. 띄우고 기록할 뿐이다.
"""

import os
import socket
import subprocess
import sys
import threading
import time

from ctfkit.console import log
from ctfkit.registry import TransformError
from ctfkit.wire import WireLog

GUI_HINTS = {
    "serve": {
        "label": "로컬 서버 띄우기",
        "order": 7,
        "group": "시작",
        "desc": "서버 문제의 프로그램을 127.0.0.1 에 띄우고, 접속마다 주고받은 내용을 기록합니다.",
        "actions": {},
        "fields": {
            "program": {"label": "프로그램 (실행 파일 또는 .py)", "kind": "file"},
            "port": {"label": "포트"},
            "flag": {"label": "가짜 플래그"},
            "once": {"label": "접속 한 번만 받고 끝내기"},
        },
    },
}

DEFAULT_PORT = 31337
FAKE_FLAG = "DH{local_test_flag}"


def register(subparsers):
    p = subparsers.add_parser("serve", help="서버 문제의 프로그램을 127.0.0.1 에 띄우기 (접속마다 실행, 주고받은 내용 기록)")
    p.add_argument("program", help="실행 파일 또는 .py")
    p.add_argument("args", nargs="*", help="프로그램에 넘길 인자")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"포트 (기본 {DEFAULT_PORT})")
    p.add_argument("--flag", default=FAKE_FLAG, help=f"가짜 플래그 (기본 {FAKE_FLAG}). 프로그램 폴더에 flag·flag.txt 가 없을 때만 만든다")
    p.add_argument("--log", default="serve-log", help="주고받은 내용을 남길 폴더 (기본 serve-log)")
    p.add_argument("--timeout", type=int, default=120, help="접속 하나의 최대 시간(초, 기본 120)")
    p.add_argument("--once", action="store_true", help="접속 한 번만 받고 끝낸다")
    p.set_defaults(func=_run)


def is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def wsl_path(path: str) -> str:
    path = os.path.abspath(path)
    drive, rest = os.path.splitdrive(path)
    return f"/mnt/{drive[0].lower()}{rest.replace(os.sep, '/')}" if drive else path


def command(program: str, args: list) -> list:
    """프로그램을 실행할 명령. .py 는 지금 파이썬으로(-u: 출력을 바로 보냄), 윈도우의 ELF 는 WSL 로."""
    if program.endswith(".py"):
        return [sys.executable, "-u", os.path.abspath(program), *args]   # 작업 폴더를 프로그램 폴더로 옮기므로 절대 경로
    if os.name == "nt" and is_elf(program):
        return ["wsl", "--", "stdbuf", "-o0", "-e0", wsl_path(program), *args]
    path = os.path.abspath(program)
    if os.name != "nt" and not os.access(path, os.X_OK):
        raise TransformError(f"실행 권한이 없습니다: chmod +x {program}")
    return [path, *args]


def _plant_flags(folder: str, flag: str) -> list[str]:
    made = []
    for name in ("flag", "flag.txt"):
        path = os.path.join(folder, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(flag + "\n")
            made.append(path)
    return made


class Session:
    """접속 하나: 프로그램을 띄우고 소켓과 잇는다. 주고받은 내용을 기록 파일에 적는다."""

    def __init__(self, conn: socket.socket, cmd: list, cwd: str, log_path: str, timeout: int,
                 wire: "WireLog | None" = None, peer: str = ""):
        self.conn, self.cmd, self.cwd, self.log_path, self.timeout = conn, cmd, cwd, log_path, timeout
        self.wire, self.wire_id = wire, (wire.new_conn() if wire else 0)
        if wire:
            wire.write(self.wire_id, "open", peer=peer, target=" ".join(os.path.basename(c) for c in cmd[-2:]))
        self.lock = threading.Lock()
        self.logf = None

    def _write(self, mark: str, data: bytes) -> None:
        if self.wire:
            self.wire.write(self.wire_id, "send" if mark == ">>>" else "recv", data)
        with self.lock:
            text = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "")
            if not text:
                return
            for line in text.splitlines(keepends=True) or [""]:
                self.logf.write(f"{mark} {line}" if line.endswith("\n") else f"{mark} {line}\n")
            self.logf.flush()

    def run(self) -> int | None:
        with open(self.log_path, "w", encoding="utf-8", newline="\n") as self.logf:
            self.logf.write(f"# {time.strftime('%Y-%m-%d %H:%M:%S')} {' '.join(self.cmd)}\n")
            proc = subprocess.Popen(self.cmd, cwd=self.cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, bufsize=0)

            def to_program():
                try:
                    while True:
                        data = self.conn.recv(4096)
                        if not data:
                            break
                        self._write(">>>", data)
                        proc.stdin.write(data)
                        proc.stdin.flush()
                except OSError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            reader = threading.Thread(target=to_program, daemon=True)
            reader.start()
            deadline = time.time() + self.timeout
            try:
                while True:
                    data = proc.stdout.read1(4096) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
                    if not data:
                        break
                    self._write("<<<", data)
                    self.conn.sendall(data)
                    if time.time() > deadline:
                        self.logf.write("# 시간 초과로 끊음\n")
                        break
            except OSError:
                pass
            finally:
                if proc.poll() is None:
                    proc.kill()
                code = proc.wait()
                self.logf.write(f"# 종료 코드 {code}\n")
                if self.wire:
                    self.wire.write(self.wire_id, "close", code=code)
                try:
                    self.conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.conn.close()
            return code


def _run(args):
    if not os.path.isfile(args.program):
        raise TransformError(f"파일이 없습니다: {args.program}")
    cmd = command(args.program, args.args)
    cwd = os.path.dirname(os.path.abspath(args.program))
    os.makedirs(args.log, exist_ok=True)
    wire = WireLog(os.path.join(args.log, "wire.jsonl"))
    planted = _plant_flags(cwd, args.flag) if args.flag else []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(("127.0.0.1", args.port))
    except OSError as e:
        raise TransformError(f"포트 {args.port} 를 열 수 없습니다: {e}") from e
    server.listen(8)
    print(f"서버: 127.0.0.1:{args.port} → {' '.join(cmd)}", flush=True)
    print(f"접속: nc 127.0.0.1 {args.port}   (풀이 스크립트: ctfkit template remote <소스> --host 127.0.0.1 --port {args.port})",
          flush=True)
    if planted:
        print(f"가짜 플래그: {args.flag} → {', '.join(os.path.basename(p) for p in planted)} (끝나면 지움)", flush=True)
    print(f"기록: {os.path.abspath(args.log)}   (끝내기: Ctrl+C)", flush=True)
    count = 0
    try:
        while True:
            conn, addr = server.accept()
            count += 1
            path = os.path.join(args.log, f"{time.strftime('%H%M%S')}-{count}.txt")
            log(f"[{count}] 접속 {addr[0]}:{addr[1]} → 기록 {path}")
            session = Session(conn, cmd, cwd, path, args.timeout, wire, f"{addr[0]}:{addr[1]}")
            if args.once:
                session.run()
                break
            threading.Thread(target=session.run, daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
        wire.close()
        for p in planted:
            try:
                os.remove(p)
            except OSError:
                pass
    print(f"접속 {count}번, 기록: {os.path.abspath(args.log)}")
    return 0
