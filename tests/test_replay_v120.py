"""풀이 과정 그림: 기록 중계기(wire), 모의 서버 문제, replay HTML."""

import json
import random
import socket
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench import agent  # noqa: E402
from ctfkit import replay, wire  # noqa: E402
from ctfkit.cli import main  # noqa: E402


def _get(url, cookie=None):
    req = urllib.request.Request(url, headers={"Cookie": cookie} if cookie else {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode(), r.headers.get("Set-Cookie")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), None


def test_web_login_mock_is_solvable_through_recording_relay(tmp_path):
    work = tmp_path / "web-login-B-x"
    chall = work / "chall"
    chall.mkdir(parents=True)
    flag = agent.build_web_login(chall, random.Random(1))
    assert "DH{fake_flag}" in (chall / "app.py").read_text(encoding="utf-8")   # 에이전트 쪽 소스에 진짜 플래그 없음
    server = agent.PyServer(tmp_path / "web-login-B-x-srv")
    port = server.start()
    relay = wire.Relay(("127.0.0.1", port), str(work / "wire.jsonl"))
    rport = relay.start()
    try:
        base = f"http://127.0.0.1:{rport}"
        assert _get(base + "/flag")[0] == 403
        code, body, cookie = _get(base + "/login?id=admin'--&pw=x")
        assert code == 200 and cookie == "user=admin"
        assert _get(base + "/flag", cookie)[1] == flag
    finally:
        relay.stop()
        server.stop()
    rows = wire.read(str(work / "wire.jsonl"))
    sent = b"".join(r["data"] for r in rows if r["ev"] == "send")
    got = b"".join(r["data"] for r in rows if r["ev"] == "recv")
    assert b"GET /login?id=admin'--" in sent and flag.encode() in got
    assert {r["ev"] for r in rows} >= {"open", "send", "recv", "close"}


def _stream(path: Path, t0: float, calls):
    lines = []
    for i, (cmd, out, dt, dur) in enumerate(calls):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t0 + dt))
        te = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t0 + dt + dur))
        lines.append({"type": "assistant", "timestamp": ts + "Z", "message": {"content": [
            {"type": "tool_use", "id": f"t{i}", "name": "Bash", "input": {"command": cmd}}]}})
        lines.append({"type": "user", "timestamp": te + "Z", "message": {"content": [
            {"type": "tool_result", "tool_use_id": f"t{i}", "content": out}]}})
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")


def test_replay_puts_wire_messages_under_the_command_that_ran(tmp_path):
    t0 = 1_800_000_000.0
    _stream(tmp_path / "stream.jsonl", t0, [("ls chall", "app.py", 0, 1), ("python solve.py", "DH{abc}", 10, 5)])
    w = wire.WireLog(str(tmp_path / "wire.jsonl"))
    w.write(1, "open")
    w.close()
    rows = [{"t": t0 + 11, "conn": 1, "ev": "send", "b64": "R0VUIC9mbGFnIEhUVFAvMS4xDQoNCg=="},   # GET /flag
            {"t": t0 + 12, "conn": 1, "ev": "recv", "b64": "SFRUUC8xLjEgMjAwIE9LDQoNCkRIe2FiY30="}]   # 200 OK + DH{abc}
    (tmp_path / "wire.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    story = replay.build(str(tmp_path / "stream.jsonl"), [str(tmp_path / "wire.jsonl")])
    assert [len(c.msgs) for c in story.calls] == [0, 2]
    assert replay.label(story.calls[1].msgs[0]) == "GET /flag"
    assert replay.label(story.calls[1].msgs[1]).startswith("200 OK")
    assert main(["replay", str(tmp_path)]) == 0
    page = (tmp_path / "replay.html").read_text(encoding="utf-8")
    assert "GET /flag" in page and "★" in page and "에이전트" in page


def test_replay_guesses_curl_without_wire_log_and_marks_it(tmp_path):
    _stream(tmp_path / "stream.jsonl", 1_800_000_000.0,
            [("curl -s -X POST -d 'id=admin' -H 'X-Test: 1' http://10.0.0.5:8000/login | head", "hello admin", 0, 1)])
    story = replay.build(str(tmp_path / "stream.jsonl"), [])
    send, recv = story.calls[0].msgs
    assert send.guessed and send.data.startswith(b"POST /login HTTP/1.1\r\nHost: 10.0.0.5:8000\r\nX-Test: 1")
    assert send.data.endswith(b"id=admin") and recv.data == b"hello admin"
    page = replay.render(story)
    assert "추정" in page


def test_serve_also_writes_wire_log(tmp_path, monkeypatch):
    import threading

    (tmp_path / "p.py").write_text("print('hi')\nprint(input())\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    t = threading.Thread(target=main, args=(["serve", "p.py", "--port", str(port), "--once"],), daemon=True)
    t.start()
    for _ in range(100):
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=10)
            break
        except OSError:
            time.sleep(0.05)
    c.sendall(b"echo\n")
    while c.recv(1024):
        pass
    c.close()
    t.join(15)
    rows = wire.read(str(tmp_path / "serve-log" / "wire.jsonl"))
    assert [r["ev"] for r in rows][0] == "open" and rows[-1]["ev"] == "close"
    assert any(r["ev"] == "send" and r["data"] == b"echo\n" for r in rows)


def test_replay_hides_home_folder_and_account_name(monkeypatch):
    """그림을 남에게 보여 줄 때 내 컴퓨터 계정 이름이 나가지 않게 한다."""
    monkeypatch.setenv("HOME", "/home/alice")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\alice")
    text = r"C:\Users\alice\work /c/Users/alice/x /mnt/c/Users/Alice/y drwxr-xr-x 1 alice 197609 alicea"
    out = replay.hide_home(text)
    assert "alice " not in out and out.count("~") == 3 and "1 user 197609" in out and "alicea" in out


def test_replay_page_has_overview_icons_and_player(tmp_path):
    """요약 흐름도(세 칸 그림 + 오간 횟수), 화살표 아이콘, 재생 버튼."""
    t0 = 1_800_000_000.0
    _stream(tmp_path / "stream.jsonl", t0, [("python solve.py", "DH{abc}", 0, 5)])
    rows = [{"t": t0 + 1, "conn": 1, "ev": "send", "b64": "R0VUIC9mbGFnIEhUVFAvMS4xDQoNCg=="},
            {"t": t0 + 2, "conn": 1, "ev": "recv", "b64": "SFRUUC8xLjEgMjAwIE9LDQoNCkRIe2FiY30="}]
    (tmp_path / "wire.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    page = replay.render(replay.build(str(tmp_path / "stream.jsonl"), [str(tmp_path / "wire.jsonl")]))
    assert 'class="overview"' in page and "요청 1" in page and "응답 1" in page and "명령 1" in page
    assert page.count('class="ic"') >= 5 and "id='play'" in page and "class=\"dot\"" in page
