"""문제 풀이 과정을 시퀀스 다이어그램(HTML 한 파일)으로 그린다.

세 칸: 에이전트(생각·결정) | 로컬(셸 명령·파일) | 서버(주고받은 바이트).
- 에이전트 기록: Claude Code 의 stream-json(`claude -p --output-format stream-json`) 또는 세션 기록(.jsonl).
  둘 다 한 줄이 {"type": "assistant"|"user", "timestamp": ..., "message": {"content": [...]}} 이다.
- 통신 기록: wire.jsonl (`ctfkit relay`·`ctfkit serve` 가 씀, ctfkit/wire.py).
두 기록을 시간으로 합친다. 명령 하나가 실행되는 동안 오간 통신은 그 명령 아래에 들어간다.
통신 기록이 없을 때 curl 명령은 명령과 출력에서 요청·응답을 추정해 점선으로 그린다 (실제 바이트가 아님을 표시).
"""

from __future__ import annotations

import html
import json
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime

from ctfkit import wire as wire_mod

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{1,12}\{[^\s{}]{3,200}\}")
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")
FOLD_AFTER = 8          # 명령 하나에 통신 메시지가 이보다 많으면 가운데를 접는다
SHOW_HEAD, SHOW_TAIL = 4, 2   # 짝수: 요청·응답 쌍이 잘리지 않게


# ---------------------------------------------------------------- 사건

@dataclass
class Msg:
    """서버와 주고받은 메시지 하나 (같은 방향으로 이어진 조각을 합친 것)."""
    t: float
    conn: int
    ev: str                  # send | recv | open | close | error
    data: bytes = b""
    info: dict = field(default_factory=dict)
    guessed: bool = False    # 통신 기록 없이 curl 명령에서 추정한 것


@dataclass
class Call:
    """에이전트가 부른 도구 하나 (셸 명령·파일 읽기 등)와 그 결과, 그 사이에 오간 통신."""
    t: float
    name: str
    inp: dict
    tid: str
    end: float | None = None
    output: str = ""
    error: bool = False
    msgs: list = field(default_factory=list)
    think: float = 0.0       # 이 도구를 부르기 전 생각한 시간(초)


@dataclass
class Story:
    calls: list
    said: list               # [(t, 글)] 에이전트가 쓴 말
    loose: list              # 어느 명령에도 속하지 않은 통신 (사람이 직접 nc 한 것 등)
    start: float | None
    end: float | None


def _ts(text) -> float | None:
    if isinstance(text, (int, float)):
        return float(text)
    if not text:
        return None
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text")
    return ""


def read_agent(path: str) -> tuple[list, list]:
    """(도구 호출 목록, 에이전트의 말 목록). 모르는 줄은 건너뛴다."""
    calls, said, by_id = [], [], {}
    last_t = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            kind = row.get("type")
            msg = row.get("message")
            if kind not in ("assistant", "user") or not isinstance(msg, dict):
                continue
            t = _ts(row.get("timestamp"))
            content = msg.get("content")
            if not isinstance(content, list):
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if kind == "assistant" and btype == "tool_use":
                    call = Call(t or 0.0, block.get("name", "?"), block.get("input") or {}, block.get("id", ""))
                    call.think = max(0.0, (t - last_t)) if (t and last_t) else 0.0
                    calls.append(call)
                    by_id[call.tid] = call
                elif kind == "assistant" and btype == "text" and block.get("text", "").strip():
                    said.append((t or 0.0, block["text"].strip()))
                elif kind == "user" and btype == "tool_result":
                    call = by_id.get(block.get("tool_use_id"))
                    if call is not None:
                        call.end = t
                        call.output = _text_of(block.get("content"))
                        call.error = bool(block.get("is_error"))
            if t:
                last_t = t
    return calls, said


def read_wire(paths: list[str]) -> list[Msg]:
    """wire.jsonl 들을 읽어, 같은 접속·같은 방향으로 이어진 조각을 메시지 하나로 합친다."""
    rows = []
    for i, path in enumerate(paths):
        for row in wire_mod.read(path):
            row["conn"] = (i + 1) * 100000 + int(row.get("conn", 0)) if len(paths) > 1 else int(row.get("conn", 0))
            rows.append(row)
    rows.sort(key=lambda r: r.get("t", 0))
    out: list[Msg] = []
    last: dict[int, Msg] = {}
    for row in rows:
        ev, conn = row.get("ev"), row["conn"]
        prev = last.get(conn)
        if ev in ("send", "recv") and prev is not None and prev.ev == ev and row["t"] - prev.t < 1.0:
            prev.data += row["data"]
            continue
        info = {k: v for k, v in row.items() if k not in ("t", "conn", "ev", "b64", "data")}
        m = Msg(float(row.get("t", 0)), conn, ev, row["data"], info)
        out.append(m)
        last[conn] = m
    return out


def build(agent_path: str | None, wire_paths: list[str]) -> Story:
    calls, said = read_agent(agent_path) if agent_path else ([], [])
    msgs = read_wire(wire_paths) if wire_paths else []
    loose = []
    for m in msgs:
        owner = None
        for c in calls:   # 명령이 실행되는 동안(호출 ~ 결과) 오간 통신
            end = c.end if c.end is not None else float("inf")
            if c.t - 0.5 <= m.t <= end + 0.5:
                owner = c
        (owner.msgs if owner else loose).append(m)
    for c in calls:
        if not c.msgs and c.name == "Bash":
            c.msgs = guess_curl(c)
    times = [c.t for c in calls] + [m.t for m in msgs] + [t for t, _ in said]
    ends = [c.end for c in calls if c.end] + times
    return Story(calls, said, loose, min(times) if times else None, max(ends) if ends else None)


# ---------------------------------------------------------------- curl 추정 (통신 기록이 없을 때)

def guess_curl(call: Call) -> list[Msg]:
    """curl 명령 하나를 요청 → 응답으로 추정한다. 셸 파이프·여러 명령이면 첫 curl 만 본다."""
    cmd = str(call.inp.get("command", ""))
    if "curl " not in cmd and not cmd.startswith("curl"):
        return []
    try:
        words = shlex.split(cmd[cmd.index("curl"):], posix=True)
    except ValueError:
        return []
    method, url, headers, body = None, None, [], None
    stop = {"|", "&&", ";", "||", ">"}
    i = 1
    while i < len(words):
        w = words[i]
        if w in stop:
            break
        nxt = words[i + 1] if i + 1 < len(words) else ""
        if w in ("-X", "--request"):
            method, i = nxt, i + 2
            continue
        if w in ("-H", "--header"):
            headers.append(nxt)
            i += 2
            continue
        if w in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form"):
            body = nxt if body is None else body + "&" + nxt
            i += 2
            continue
        if w in ("-b", "--cookie"):
            headers.append(f"Cookie: {nxt}")
            i += 2
            continue
        if w in ("-A", "--user-agent", "-u", "--user", "-o", "--output", "-e", "--referer", "-m", "--max-time",
                 "--connect-timeout", "-w", "--write-out"):
            i += 2
            continue
        if not w.startswith("-") and url is None:
            url = w
        i += 1
    if url is None:
        return []
    method = method or ("POST" if body is not None else "GET")
    m = re.match(r"(?:https?://)?([^/]+)(/.*)?", url)
    host, path = (m.group(1), m.group(2) or "/") if m else (url, "/")
    req = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n" + (body or "")
    t_end = call.end or call.t
    return [Msg(call.t + 0.001, 0, "send", req.encode(), {"target": host}, guessed=True),
            Msg(t_end - 0.001, 0, "recv", call.output.encode("utf-8", "replace"), {}, guessed=True)]


# ---------------------------------------------------------------- 메시지를 말로

def _printable(data: bytes) -> bool:
    if not data:
        return True
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    bad = sum(1 for ch in text if not (ch.isprintable() or ch in "\r\n\t"))
    return bad <= max(1, len(text) // 50)


def short(data: bytes, limit: int = 70) -> str:
    if not data:
        return "(빈 내용)"
    if _printable(data):
        text = data.decode("utf-8", "replace").replace("\r", "").strip()
        first = text.splitlines()[0] if text else ""
        more = " …" if len(text.splitlines()) > 1 or len(first) > limit else ""
        return (first[:limit] + more) if first else "(공백)"
    return data[:limit // 3].hex(" ") + (" …" if len(data) > limit // 3 else "") + f"  ({len(data)}바이트)"


def label(m: Msg) -> str:
    """화살표 위 한 줄. HTTP 면 요청 줄·상태 줄, 아니면 첫 줄 (바이너리는 hex)."""
    if m.ev == "open":
        return f"접속 열기 {m.info.get('target', '')}".strip()
    if m.ev == "close":
        return "접속 닫힘"
    if m.ev == "error":
        return str(m.info.get("message", "오류"))
    d = m.data
    if m.ev == "send" and d.startswith(HTTP_METHODS):
        line = d.split(b"\r\n", 1)[0].decode("latin-1")
        line = line.rsplit(" HTTP/", 1)[0]
        body = d.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in d else b""
        return line[:80] + (f"  · 본문 {short(body, 30)}" if body.strip() else "")
    if m.ev == "recv" and d.startswith(b"HTTP/"):
        status = d.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 1)[-1]
        body = d.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in d else b""
        return f"{status}  · {short(body, 50)}" if body.strip() else status
    return short(d)


def flags_in(data: bytes) -> list[str]:
    return [f.decode("latin-1") for f in FLAG_RE.findall(data or b"")]


def hexdump(data: bytes, limit: int = 4096) -> str:
    lines = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}  {chunk.hex(' '):<47}  {text}")
    if len(data) > limit:
        lines.append(f"… {len(data) - limit}바이트 더")
    return "\n".join(lines)


def call_label(c: Call) -> tuple[str, str]:
    """(짧은 이름, 자세한 내용)."""
    inp = c.inp
    if c.name == "Bash":
        cmd = str(inp.get("command", ""))
        first = cmd.strip().splitlines()[0] if cmd.strip() else ""
        return (first[:90] + (" …" if len(first) > 90 or "\n" in cmd.strip() else "")), cmd
    if c.name in ("Read", "Write", "Edit"):
        verb = {"Read": "파일 읽기", "Write": "파일 쓰기", "Edit": "파일 고치기"}[c.name]
        path = str(inp.get("file_path", ""))
        detail = str(inp.get("content", "") or inp.get("new_string", "") or "")
        return f"{verb} {path.replace(chr(92), '/').split('/')[-1]}", (path + ("\n\n" + detail if detail else ""))
    if c.name in ("Grep", "Glob"):
        return f"{'찾기' if c.name == 'Grep' else '파일 목록'} {inp.get('pattern', '')}", json.dumps(inp, ensure_ascii=False)
    return c.name, json.dumps(inp, ensure_ascii=False, indent=1)



# ---------------------------------------------------------------- 그림 (아이콘·요약 흐름도)
# 외부 파일 없이 HTML 하나로 보이도록 직접 그린 SVG. 선 색은 currentColor 라서 칸 색을 따른다.

_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{}</svg>'
ICONS = {
    # 사람·장치
    "agent": '<rect x="5" y="7" width="14" height="11" rx="3"/><circle cx="9.5" cy="12" r="1.2" fill="currentColor"/>'
             '<circle cx="14.5" cy="12" r="1.2" fill="currentColor"/><path d="M12 7V4"/><circle cx="12" cy="3.2" r="1"/>'
             '<path d="M9.5 15.5h5M3 11v3M21 11v3"/>',
    "local": '<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/><path d="M7.5 9l2 1.8-2 1.8M11.5 12.8h4"/>',
    "server": '<rect x="4" y="3.5" width="16" height="7" rx="1.5"/><rect x="4" y="13.5" width="16" height="7" rx="1.5"/>'
              '<circle cx="8" cy="7" r=".9" fill="currentColor"/><circle cx="8" cy="17" r=".9" fill="currentColor"/>'
              '<path d="M12 7h5M12 17h5"/>',
    # 오가는 것
    "cmd": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 10l3 2-3 2M12 15h5"/>',
    "file": '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4M9.5 12h6M9.5 15.5h6"/>',
    "pen": '<path d="M4 20l1-4L16 5l3 3L8 19z"/><path d="M14 7l3 3"/>',
    "search": '<circle cx="10.5" cy="10.5" r="5.5"/><path d="M15 15l5 5"/>',
    "http": '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3 3 3 14 0 17M12 3.5c-3 3-3 14 0 17"/>',
    "send": '<path d="M3 11.5L20 4l-5 16-3.5-6.5z"/><path d="M11.5 13.5L20 4"/>',
    "reply": '<path d="M3 13l3-8h12l3 8v6H3z"/><path d="M3 13h5l1.5 2.5h5L16 13h5"/>',
    "result": '<rect x="6" y="4" width="12" height="17" rx="1.5"/><path d="M9 4V2.8h6V4M9 10h6M9 13.5h6M9 17h3.5"/>',
    "flag": '<path d="M6 21V4"/><path d="M6 4.5c4-2 7 2 12 0v8c-5 2-8-2-12 0" fill="currentColor" fill-opacity=".25"/>',
    "error": '<circle cx="12" cy="12" r="8.5"/><path d="M9 9l6 6M15 9l-6 6"/>',
    "think": '<path d="M7 15.5a5 5 0 1 1 9.5-2.2A3.5 3.5 0 1 1 17 18H8a3 3 0 0 1-1-2.5z"/>'
             '<circle cx="5" cy="20" r="1"/><circle cx="3" cy="22.5" r=".6"/>',
    "chat": '<path d="M4 5h16v11H10l-5 4v-4H4z"/><path d="M8 9.5h8M8 12.5h5"/>',
    "play": '<path d="M7 4.5v15l12-7.5z" fill="currentColor"/>',
}


def icon(name: str, cls: str = "ic") -> str:
    return f'<span class="{cls}" aria-hidden="true">{_SVG.format(ICONS[name])}</span>'


def call_icon(c: "Call") -> str:
    if c.name == "Bash":
        return "cmd"
    if c.name in ("Write", "Edit"):
        return "pen"
    if c.name in ("Grep", "Glob"):
        return "search"
    return "file"


def msg_icon(m: "Msg") -> str:
    if m.ev == "error":
        return "error"
    if m.ev == "send":
        return "http" if m.data.startswith(HTTP_METHODS) else "send"
    return "flag" if flags_in(m.data) else "reply"


def _size(n: int) -> str:
    return f"{n}B" if n < 1024 else f"{n / 1024:.1f}KB"


def overview(story: "Story") -> str:
    """맨 위의 요약 흐름도: 세 칸 사이에 무엇이 몇 번, 얼마나 오갔나. 화살표 굵기는 오간 양(로그)에 비례."""
    import math

    msgs = [m for c in story.calls for m in c.msgs] + list(story.loose)
    calls = len(story.calls)
    results = sum(1 for c in story.calls if c.end is not None)
    out_bytes = sum(len(str(c.inp)) for c in story.calls)
    in_bytes = sum(len(c.output or "") for c in story.calls)
    sends = [m for m in msgs if m.ev == "send"]
    recvs = [m for m in msgs if m.ev == "recv"]
    s_bytes, r_bytes = sum(len(m.data) for m in sends), sum(len(m.data) for m in recvs)
    flag_side = "server" if any(flags_in(m.data) for m in recvs) else (
        "local" if any(flags_in((c.output or "").encode("utf-8", "replace")) for c in story.calls) else None)

    def width(n):
        return 1.5 + min(7.0, math.log2(1 + n) * 0.9)

    X = {"agent": 150, "local": 450, "server": 750}
    parts = []
    for key, label, sub, color in (("agent", "에이전트", "생각·결정", "var(--agent)"),
                                   ("local", "로컬", "셸·파일", "var(--local)"),
                                   ("server", "서버", "원격 프로그램", "var(--server)")):
        x = X[key]
        dim = key == "server" and not msgs
        parts.append(f'<g style="color:{color}" opacity="{0.35 if dim else 1}">'
                     f'<circle cx="{x}" cy="78" r="40" fill="var(--card)" stroke="currentColor" stroke-width="2.5"/>'
                     f'<svg x="{x - 22}" y="56" width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                     f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{ICONS[key]}</svg>'
                     f'<text x="{x}" y="140" text-anchor="middle" class="ovn">{label}</text>'
                     f'<text x="{x}" y="158" text-anchor="middle" class="ovs">{"통신 없음" if dim else sub}</text></g>')
        if flag_side == key:
            parts.append(f'<g style="color:var(--flag)"><svg x="{x + 22}" y="30" width="28" height="28" viewBox="0 0 24 24" '
                         f'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">{ICONS["flag"]}</svg></g>')

    def arrow(a, b, y, n, nbytes, word, color):
        if not n:
            return ""
        x1, x2 = (X[a] + 46, X[b] - 46) if X[a] < X[b] else (X[a] - 46, X[b] + 46)
        w = width(nbytes)
        head = 9 + w
        tip = x2
        base = x2 - head if x2 > x1 else x2 + head
        mid = (x1 + x2) / 2
        return (f'<g style="color:{color}"><line x1="{x1}" y1="{y}" x2="{base}" y2="{y}" stroke="currentColor" '
                f'stroke-width="{w:.1f}" stroke-linecap="round"/>'
                f'<path d="M{base} {y - head * .6} L{tip} {y} L{base} {y + head * .6} z" fill="currentColor"/>'
                f'<text x="{mid}" y="{y - 9 - w / 2:.0f}" text-anchor="middle" class="ovl">{word} {n}'
                f'<tspan class="ovs"> · {_size(nbytes)}</tspan></text></g>')

    parts.append(arrow("agent", "local", 62, calls, out_bytes, "명령", "var(--agent)"))
    parts.append(arrow("local", "agent", 104, results, in_bytes, "결과", "var(--local)"))
    parts.append(arrow("local", "server", 62, len(sends), s_bytes, "요청", "var(--server)"))
    parts.append(arrow("server", "local", 104, len(recvs), r_bytes, "응답", "var(--server)"))
    return (f'<svg class="overview" viewBox="0 0 900 170" role="img" aria-label="세 칸 사이에 오간 양 요약">'
            f'{"".join(parts)}</svg>')


PLAY_JS = """
<script>
(function(){
  const rows=[...document.querySelectorAll('main > .row, main > .note, main > details.row')];
  const btn=document.getElementById('play');
  let timer=null;
  function stop(){clearTimeout(timer);timer=null;btn.classList.remove('on');rows.forEach(r=>r.classList.remove('hid'));
    btn.querySelector('b').textContent='재생';}
  btn.addEventListener('click',()=>{
    if(timer){stop();return;}
    btn.classList.add('on');btn.querySelector('b').textContent='멈춤';
    rows.forEach(r=>r.classList.add('hid'));
    let i=0;
    (function next(){
      if(i>=rows.length){stop();return;}
      const r=rows[i++];r.classList.remove('hid');
      const a=r.querySelector('.arrow');
      if(a){a.classList.remove('go');void a.offsetWidth;a.classList.add('go');}
      r.scrollIntoView({block:'nearest',behavior:'smooth'});
      timer=setTimeout(next, a ? 620 : 380);
    })();
  });
})();
</script>
"""

# ---------------------------------------------------------------- HTML

CSS = """
:root{--bg:#fbfbfa;--fg:#1d1d1f;--mut:#6b6b70;--line:#d8d8dc;--card:#ffffff;--agent:#257de0;--local:#6b6b70;
--server:#e0621a;--flag:#b7791f;--flagbg:#fff6e0;--err:#c43c3c;--code:#f2f2f0}
@media (prefers-color-scheme:dark){:root{--bg:#16171a;--fg:#e8e8ea;--mut:#9a9aa2;--line:#34353a;--card:#1f2024;
--agent:#5aa2f0;--local:#a0a0a8;--server:#f2894a;--flag:#f0c060;--flagbg:#3a3020;--err:#f07070;--code:#26272b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,"Malgun Gothic",sans-serif}
header{padding:20px 28px 8px}h1{font-size:18px;margin:0 0 6px}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0}.chip{background:var(--card);border:1px solid var(--line);
border-radius:999px;padding:2px 10px;font-size:12px;color:var(--mut)}.chip b{color:var(--fg)}
.legend{font-size:12px;color:var(--mut);margin:4px 0 0}.legend span{margin-right:14px}
.lanes{position:sticky;top:0;z-index:5;display:grid;grid-template-columns:1fr 1fr 1fr;background:var(--bg);
border-bottom:1px solid var(--line);padding:8px 28px}.lanes div{text-align:center;font-weight:600}
.lanes .a{color:var(--agent)}.lanes .l{color:var(--local)}.lanes .s{color:var(--server)}
main{position:relative;padding:8px 28px 60px}
.life{position:absolute;top:0;bottom:0;width:0;border-left:2px dashed var(--line)}
.row{position:relative;margin:2px 0}
details>summary{list-style:none;cursor:pointer}details>summary::-webkit-details-marker{display:none}
.arrow{position:relative;height:34px}
.arrow .ln{position:absolute;top:22px;height:0;border-top:2px solid currentColor}
.arrow .ln.g{border-top-style:dashed}
.arrow .hd{position:absolute;top:17px;width:0;height:0;border-top:6px solid transparent;border-bottom:6px solid transparent}
.arrow .hd.r{border-left:9px solid currentColor}.arrow .hd.l{border-right:9px solid currentColor}
.arrow .tx{position:absolute;top:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font:12px/18px ui-monospace,Consolas,monospace;
color:var(--fg);text-align:center;padding:0 4px}
.arrow .no{color:var(--mut);margin-right:6px}
.c-agent{color:var(--agent)}.c-local{color:var(--local)}.c-server{color:var(--server)}.c-err{color:var(--err)}
.note{margin:4px 0;font-size:12px;color:var(--mut);width:31%;margin-left:1%;border-left:3px solid var(--agent);padding:2px 8px;
background:var(--card)}
.note.say{color:var(--fg);white-space:pre-wrap;width:60%}
.panel{margin:4px 3% 10px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.panel h4{margin:0 0 6px;font-size:12px;color:var(--mut);font-weight:600}
pre{margin:0 0 8px;background:var(--code);padding:8px;border-radius:6px;overflow:auto;max-height:340px;
font:12px/1.45 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
.flag .tx{background:var(--flagbg);border-radius:4px;font-weight:700}.star{color:var(--flag)}
.fold{margin:2px 0 2px 34%;width:32%;text-align:center;font-size:12px;color:var(--mut);border:1px dashed var(--line);border-radius:6px;padding:2px}
.ts{position:absolute;left:-26px;top:0;font-size:10px;color:var(--mut);width:24px;text-align:right}
.guess{font-size:11px;color:var(--mut)}
.ic{display:inline-block;width:15px;height:15px;vertical-align:-3px;margin-right:5px}.ic svg{width:100%;height:100%}
.lanes .ic{width:22px;height:22px;vertical-align:-5px}
.note .ic{width:14px;height:14px;color:var(--agent)}
.arrow .dot{position:absolute;top:17px;width:12px;height:12px;border-radius:50%;background:currentColor;opacity:0;
box-shadow:0 0 0 4px color-mix(in srgb,currentColor 25%,transparent)}
.arrow.go .dot{animation:fly .55s ease-in-out}
@keyframes fly{0%{left:var(--a);opacity:1}100%{left:var(--b);opacity:.9}}
.hid{display:none}
.overview{display:block;width:100%;max-width:900px;height:auto;margin:6px 0 2px}
.ovn{font:600 15px system-ui,"Malgun Gothic",sans-serif;fill:var(--fg)}.ovs{font:12px system-ui,"Malgun Gothic",sans-serif;fill:var(--mut)}
.ovl{font:600 13px system-ui,"Malgun Gothic",sans-serif;fill:currentColor}
#play{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--card);color:var(--fg);
border-radius:999px;padding:4px 14px 4px 10px;font:600 13px system-ui,"Malgun Gothic",sans-serif;cursor:pointer;margin:6px 0}
#play .ic{width:14px;height:14px;margin:0;color:var(--agent)}#play.on{border-color:var(--agent)}
"""

LANE_X = {"agent": 1 / 6, "local": 3 / 6, "server": 5 / 6}


def _arrow(src: str, dst: str, text: str, color: str, num: str = "", guessed: bool = False, flag: bool = False,
           t_rel: float | None = None, ico: str | None = None) -> str:
    a, b = LANE_X[src] * 100, LANE_X[dst] * 100
    left, width = min(a, b), abs(b - a)
    right = b > a
    head_left = (b - 0.7) if right else b
    ts = f'<span class="ts">{t_rel:.0f}s</span>' if t_rel is not None else ""
    star = '<span class="star">★ </span>' if flag and not ico else ""
    badge = icon("flag" if flag else ico) if (ico or flag) else ""
    return (f'<div class="arrow {color}{" flag" if flag else ""}" style="--a:{a - 0.6}%;--b:{b - 0.6}%">{ts}'
            f'<div class="tx" style="left:{left}%;width:{width}%">{star}<span class="no">{html.escape(num)}</span>'
            f'{badge}{html.escape(text)}</div><span class="dot"></span>'
            f'<div class="ln{" g" if guessed else ""}" style="left:{left}%;width:{width}%"></div>'
            f'<div class="hd {"r" if right else "l"}" style="left:{head_left}%"></div></div>')


def _bytes_panel(m: Msg) -> str:
    parts = []
    if m.guessed:
        parts.append('<p class="guess">통신 기록(wire.jsonl)이 없어 curl 명령과 출력에서 추정한 내용입니다. 실제 바이트가 아닙니다.</p>')
    if m.data:
        if _printable(m.data):
            parts.append("<h4>내용 (글자)</h4><pre>" + html.escape(m.data.decode("utf-8", "replace")[:20000]) + "</pre>")
        parts.append(f"<h4>바이트 ({len(m.data)})</h4><pre>" + html.escape(hexdump(m.data)) + "</pre>")
    for k, v in m.info.items():
        parts.append(f"<h4>{html.escape(str(k))}</h4><pre>{html.escape(str(v))}</pre>")
    return '<div class="panel">' + "".join(parts) + "</div>"


def _msg_row(m: Msg, num: str, t0: float, conn_no: dict | None = None) -> str:
    if m.ev in ("send",):
        src, dst, color = "local", "server", "c-server"
    elif m.ev in ("recv",):
        src, dst, color = "server", "local", "c-server"
    elif m.ev == "error":
        src, dst, color = "local", "server", "c-err"
    else:
        src, dst, color = "local", "server", "c-local"
    flag = bool(flags_in(m.data)) and m.ev == "recv"
    text = label(m)
    if conn_no and m.conn in conn_no and len(conn_no) > 1 and not m.guessed:
        text = f"[접속 {conn_no[m.conn]}] {text}"
    arrow = _arrow(src, dst, text, color, num, m.guessed, flag, m.t - t0, msg_icon(m))
    if m.ev in ("open", "close") and not m.info:
        return f'<div class="row">{arrow}</div>'
    return f'<details class="row"><summary>{arrow}</summary>{_bytes_panel(m)}</details>'


def hide_home(text: str) -> str:
    r"""홈 폴더 경로(사용자 이름이 든)를 ~ 로 줄인다. 그림을 남에게 보여 줄 때 내 컴퓨터 계정 이름이 나가지 않게.
    C:\Users\NAME, C:/Users/NAME, /c/Users/NAME, /mnt/c/Users/NAME, /home/NAME 모양을 대소문자 없이 본다."""
    import os

    user = os.path.basename(os.path.expanduser("~").rstrip("\\/"))
    if not user or user == "~":
        return text
    name = re.escape(user)
    sep = r"(?:\\{1,2}|/)"
    pattern = (r"(?i)(?:[a-z]:" + sep + "users" + sep + name + r"|/mnt/[a-z]/users/" + name +
               r"|/[a-z]/users/" + name + r"|/home/" + name + r"|/users/" + name + r")(?![\w.-])")
    text = re.sub(pattern, "~", text)
    # ls -l 의 소유자 칸처럼 이름만 따로 나오는 곳 (단어 경계가 있을 때만)
    return re.sub(r"(?i)(?<![\w.-])" + name + r"(?![\w.-])", "user", text)


def render(story: Story, title: str = "풀이 과정") -> str:
    t0 = story.start or 0.0
    rows = []
    events = [("call", c.t, c) for c in story.calls] + [("say", t, s) for t, s in story.said] + \
             [("msg", m.t, m) for m in story.loose]
    events.sort(key=lambda e: e[1])
    n_req = sum(1 for c in story.calls for m in c.msgs if m.ev == "send") + sum(1 for m in story.loose if m.ev == "send")
    conns = {m.conn for c in story.calls for m in c.msgs if not m.guessed} | {m.conn for m in story.loose}
    guessed = any(m.guessed for c in story.calls for m in c.msgs)
    flag_t = None
    step = 0
    # 접속 열기·닫기는 줄로 그리지 않고, 메시지 앞에 [접속 n] 으로 붙인다 (HTTP 는 요청마다 열고 닫아 줄이 네 배가 됨)
    conn_no: dict = {}
    for c in story.calls:
        for m in c.msgs:
            conn_no.setdefault(m.conn, len(conn_no) + 1)
    for m in story.loose:
        conn_no.setdefault(m.conn, len(conn_no) + 1)

    def visible(ms):
        return [m for m in ms if m.ev not in ("open", "close")]
    for kind, t, obj in events:
        if kind == "say":
            rows.append(f'<div class="note say">{icon("chat")}{html.escape(obj[:1500])}</div>')
            continue
        if kind == "msg":
            if obj.ev not in ("open", "close"):
                rows.append(_msg_row(obj, "", t0, conn_no))
            continue
        c: Call = obj
        step += 1
        if c.think >= 1.0:
            rows.append(f'<div class="note">{icon("think")}생각 {c.think:.0f}초</div>')
        name, detail = call_label(c)
        rows.append(f'<details class="row"><summary>{_arrow("agent", "local", name, "c-agent", f"{step}.", t_rel=c.t - t0, ico=call_icon(c))}'
                    f'</summary><div class="panel"><h4>{html.escape(c.name)} 입력</h4><pre>{html.escape(detail[:20000])}</pre>'
                    f'{("<h4>설명</h4><pre>" + html.escape(str(c.inp.get("description"))) + "</pre>") if c.inp.get("description") else ""}'
                    f'</div></details>')
        msgs = visible(c.msgs)
        sub = 0
        shown = msgs if len(msgs) <= FOLD_AFTER else msgs[:SHOW_HEAD]
        for m in shown:
            sub += 1
            rows.append(_msg_row(m, f"{step}.{sub}", t0, conn_no))
        if len(msgs) > FOLD_AFTER:
            middle = msgs[SHOW_HEAD:len(msgs) - SHOW_TAIL]
            sends = sum(1 for m in middle if m.ev == "send")
            inner = "".join(_msg_row(m, f"{step}.{SHOW_HEAD + i + 1}", t0, conn_no) for i, m in enumerate(middle))
            rows.append(f'<details class="row"><summary><div class="fold">… 같은 흐름 {len(middle)}개 (요청 {sends}번) 펼치기</div>'
                        f'</summary>{inner}</details>')
            for i, m in enumerate(msgs[len(msgs) - SHOW_TAIL:]):
                rows.append(_msg_row(m, f"{step}.{len(msgs) - SHOW_TAIL + i + 1}", t0, conn_no))
        out = c.output or ""
        found = flags_in(out.encode("utf-8", "replace"))
        if found and flag_t is None:
            flag_t = (c.end or c.t) - t0
        res = "오류: " + short(out.encode("utf-8", "replace"), 60) if c.error else short(out.encode("utf-8", "replace"), 70)
        if found:   # 플래그가 나온 결과는 첫 줄 대신 플래그가 있는 줄을 보인다
            line = next(ln for ln in out.splitlines() if found[0] in ln)
            res = line.strip()[:90]
        rows.append(f'<details class="row"><summary>{_arrow("local", "agent", res, "c-err" if c.error else "c-local", "", flag=bool(found), t_rel=(c.end or c.t) - t0,
                    ico="error" if c.error else "result")}'
                    f'</summary><div class="panel"><h4>결과</h4><pre>{html.escape(out[:20000])}</pre></div></details>')
    total = (story.end - story.start) if (story.start is not None and story.end is not None) else 0
    chips = [f"<span class='chip'>걸린 시간 <b>{total:.0f}초</b></span>",
             f"<span class='chip'>도구 호출 <b>{len(story.calls)}</b></span>",
             f"<span class='chip'>서버 접속 <b>{len(conns)}</b></span>",
             f"<span class='chip'>보낸 요청 <b>{n_req}</b></span>"]
    if flag_t is not None:
        chips.append(f"<span class='chip'>★ 플래그가 처음 보인 때 <b>{flag_t:.0f}초</b></span>")
    lifes = "".join(f'<div class="life" style="left:calc(28px + (100% - 56px) * {x})"></div>' for x in LANE_X.values())
    legend = ("<div class='legend'><span>줄을 누르면 실제 내용(명령·바이트·hex)이 펼쳐집니다</span>"
              "<span>왼쪽 숫자: 시작부터 지난 초</span>" + ("<span>점선: 통신 기록 없이 curl 명령에서 추정</span>" if guessed else "") +
              f"<span class='star'>{icon('flag')}플래그 형식이 보인 곳</span><span>▶ 재생: 단계가 차례로 나타나고 점이 화살표를 따라 움직입니다</span></div>")
    return hide_home("<!DOCTYPE html><html lang='ko'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
            f"<title>{html.escape(title)}</title><style>{CSS}</style></head><body>"
            f"<header><h1>{html.escape(title)}</h1><div class='chips'>{''.join(chips)}</div>{overview(story)}"
            f"<button id='play' type='button'>{icon('play')}<b>재생</b></button>{legend}</header>"
            f"<div class='lanes'><div class='a'>{icon('agent')}에이전트</div><div class='l'>{icon('local')}로컬</div>"
            f"<div class='s'>{icon('server')}서버</div></div>"
            f"<main>{lifes}{''.join(rows)}</main>{PLAY_JS}</body></html>")
