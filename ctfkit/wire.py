"""서버와 주고받은 바이트의 기록 (wire.jsonl) 과 기록하는 중계기.

한 줄이 한 사건이다. 시간은 유닉스 초(소수), 바이트는 base64 로 그대로 둔다 (바이너리도 잃지 않게).

  {"t": 1764851234.12, "conn": 1, "ev": "open", "peer": "127.0.0.1:51234", "target": "example.com:1337"}
  {"t": 1764851234.15, "conn": 1, "ev": "send", "b64": "R0VUIC8gSFRUUC8xLjENCg0K"}    # 풀이자 → 서버
  {"t": 1764851234.20, "conn": 1, "ev": "recv", "b64": "SFRUUC8xLjEgMjAwIE9LDQo="}    # 서버 → 풀이자
  {"t": 1764851234.30, "conn": 1, "ev": "close"}

`ctfkit relay` 와 `ctfkit serve` 가 쓰고, `ctfkit replay` 가 읽어 요청·응답 그림을 그린다.
중계기는 바이트를 바꾸지 않는다. TLS(https) 는 암호화된 채로 지나가므로 내용은 볼 수 없다.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import threading
import time


class WireLog:
    """여러 스레드가 함께 쓰는 wire.jsonl. 접속 번호를 나눠 준다."""

    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self._f = open(path, "a", encoding="utf-8", newline="\n")
        self._lock = threading.Lock()
        self._next = 0

    def new_conn(self) -> int:
        with self._lock:
            self._next += 1
            return self._next

    def write(self, conn: int, ev: str, data: bytes = b"", **extra) -> None:
        row = {"t": round(time.time(), 4), "conn": conn, "ev": ev, **extra}
        if data:
            row["b64"] = base64.b64encode(data).decode("ascii")
        with self._lock:
            if self._f.closed:   # 중계기를 끈 뒤 늦게 끝난 접속의 기록은 버린다
                return
            self._f.write(json.dumps(row, ensure_ascii=False) + "\n")
            self._f.flush()

    def close(self) -> None:
        with self._lock:
            self._f.close()


def read(path: str) -> list[dict]:
    """wire.jsonl 을 읽는다. 바이트는 row["data"] 로 풀어 둔다. 깨진 줄은 건너뛴다."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            row["data"] = base64.b64decode(row["b64"]) if row.get("b64") else b""
            rows.append(row)
    return rows


def _pipe(src: socket.socket, dst: socket.socket, wire: WireLog, conn: int, ev: str) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            wire.write(conn, ev, data)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def relay_one(client: socket.socket, peer, target: tuple[str, int], wire: WireLog) -> None:
    """접속 하나를 target 으로 잇고 양방향을 기록한다."""
    conn = wire.new_conn()
    wire.write(conn, "open", peer=f"{peer[0]}:{peer[1]}", target=f"{target[0]}:{target[1]}")
    try:
        upstream = socket.create_connection(target, timeout=15)
        upstream.settimeout(None)
    except OSError as e:
        wire.write(conn, "error", message=f"서버에 접속하지 못함: {e}")
        client.close()
        return
    back = threading.Thread(target=_pipe, args=(upstream, client, wire, conn, "recv"), daemon=True)
    back.start()
    _pipe(client, upstream, wire, conn, "send")
    back.join()
    for s in (client, upstream):
        try:
            s.close()
        except OSError:
            pass
    wire.write(conn, "close")


class Relay:
    """127.0.0.1:port 에서 받아 target 으로 넘기는 기록 중계기. start() 는 바로 돌아오고, 받기는 스레드에서 한다."""

    def __init__(self, target: tuple[str, int], wire_path: str, port: int = 0):
        self.target = target
        self.wire = WireLog(wire_path)
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", port))
        self.server.listen(16)
        self.port = self.server.getsockname()[1]
        self._stop = False

    def start(self) -> int:
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self.port

    def serve_forever(self, once: bool = False) -> None:
        while not self._stop:
            try:
                client, peer = self.server.accept()
            except OSError:
                break
            if once:
                relay_one(client, peer, self.target, self.wire)
                break
            threading.Thread(target=relay_one, args=(client, peer, self.target, self.wire), daemon=True).start()

    def stop(self) -> None:
        self._stop = True
        try:
            self.server.close()
        except OSError:
            pass
        self.wire.close()
