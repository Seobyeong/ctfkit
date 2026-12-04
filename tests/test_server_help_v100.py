"""서버 문제 돕기: 배포 파일 읽기(deploy)와 로컬 서버(serve)."""

import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ctfkit import deploy  # noqa: E402
from ctfkit.cli import main  # noqa: E402

DOCKERFILE = """FROM ubuntu:22.04
RUN apt-get update && apt-get install -y socat
WORKDIR /home/ctf
COPY chall /home/ctf/chall
COPY flag.txt /home/ctf/
EXPOSE 1337
CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:./chall,stderr"]
"""
XINETD = """service chall
{
    port        = 31337
    server      = /home/ctf/run.sh
    server_args = --quiet
}
"""
COMPOSE = """services:
  web:
    build: .
    ports:
      - "8000:5000"
    environment:
      - FLAG=DH{fake}
"""


def test_dockerfile_ports_command_flag_and_program():
    d = deploy.parse_files({"Dockerfile": DOCKERFILE})
    assert [p for p, _ in d.ports] == [1337]
    assert d.flags[0][0] == "/home/ctf/flag.txt"
    assert d.program() == "chall" and d.base == "ubuntu:22.04" and not d.web


def test_xinetd_and_compose():
    d = deploy.parse_files({"chall.xinetd": XINETD})
    assert [p for p, _ in d.ports] == [31337] and d.program() == "run.sh"
    c = deploy.parse_files({"docker-compose.yml": COMPOSE, "Dockerfile": "FROM python:3.12\nCMD gunicorn app:app\n"})
    assert 8000 in [p for p, _ in c.ports] and c.web
    assert any("FLAG" in f for f, _ in c.flags)


def test_start_writes_server_section_and_serve_tip(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CTFKIT_AGENT", "0")
    monkeypatch.delenv("CLAUDECODE", raising=False)
    prob = tmp_path / "prob"
    prob.mkdir()
    (prob / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    (prob / "chall").write_bytes(b"\x7fELF" + b"\x00" * 60)
    main(["start", str(prob), "--root", str(tmp_path / "ws")])
    out = capsys.readouterr().out
    assert "서버: 포트: 1337" in out and "다음: serve files/chall --port 1337" in out
    agents = (tmp_path / "ws" / "prob" / "AGENTS.md").read_text(encoding="utf-8")
    assert "## 서버 구성 (배포 파일에서 읽음)" in agents and "플래그 위치: /home/ctf/flag.txt" in agents


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_serve_runs_python_server_with_fake_flag_and_logs(tmp_path, monkeypatch, capsys):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "prob.py").write_text(
        "a = input('number? ')\nprint('twice', int(a) * 2)\nprint(open('flag').read().strip())\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    port = _free_port()
    # 하위 폴더의 .py (작업 폴더를 프로그램 폴더로 옮기므로 경로가 두 번 붙던 버그)
    t = threading.Thread(target=main, args=(["serve", "sub/prob.py", "--port", str(port), "--once", "--flag", "DH{t}"],),
                         daemon=True)
    t.start()
    for _ in range(100):
        try:
            conn = socket.create_connection(("127.0.0.1", port), timeout=10)
            break
        except OSError:
            time.sleep(0.05)
    conn.sendall(b"21\n")
    data = b""
    while True:
        chunk = conn.recv(1024)
        if not chunk:
            break
        data += chunk
    conn.close()
    t.join(15)
    assert b"twice 42" in data and b"DH{t}" in data
    logs = list((tmp_path / "serve-log").iterdir())
    text = logs[0].read_text(encoding="utf-8")
    assert ">>> 21" in text and "<<< DH{t}" in text
    assert not (tmp_path / "sub" / "flag").exists()   # 만든 가짜 플래그는 끝나면 지운다
