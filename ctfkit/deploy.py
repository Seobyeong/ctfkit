"""배포 파일(Dockerfile, docker-compose, xinetd, socat 실행 스크립트)에서 서버 구성을 읽는다.

서버가 필요한 문제는 대개 "서버에서 무엇이 어떻게 도는지" 를 배포 파일로 같이 준다. 사람도 에이전트도 처음에 이 파일들을
열어 포트·실행 명령·플래그 위치를 찾는다. 여기서 그 세 가지를 뽑아 한 줄씩 적는다. 실행하지는 않는다 (읽기만).

  parse_files({"Dockerfile": text, "xinetd": text, ...}) → Deploy(ports, runs, flags, base, web)
"""

import json
import re
import shlex
from dataclasses import dataclass, field

DEPLOY_NAME = re.compile(r"(?i)^(dockerfile[\w.-]*|[\w.-]*\.dockerfile|docker-compose[\w.-]*\.ya?ml|compose\.ya?ml|"
                         r"[\w.-]*xinetd[\w.-]*|[\w.-]*\.xinetd|(run|start|entrypoint|launch|server|deploy)[\w.-]*\.sh|"
                         r"supervisord\.conf|nsjail[\w.-]*\.cfg)$")
_WEB = re.compile(r"(?i)\b(flask|gunicorn|uvicorn|node|npm|php|apache2?|nginx|express|django|uwsgi|java\s+-jar)\b")


@dataclass
class Deploy:
    ports: list = field(default_factory=list)     # [(포트, 어디서)]
    runs: list = field(default_factory=list)      # [(실행 명령, 어디서)]
    flags: list = field(default_factory=list)     # [(컨테이너 안 플래그 경로, 어디서)]
    base: str = ""                                # FROM 이미지
    user: str = ""
    web: bool = False                             # 웹 서버로 보이면 True (serve 대신 docker·앱 실행)

    def empty(self) -> bool:
        return not (self.ports or self.runs or self.flags)

    def program(self) -> str | None:
        """서버가 접속마다 실행하는 프로그램 이름 (./chall → chall). 모르면 None."""
        for cmd, _ in self.runs:
            m = re.search(r"EXEC:\s*['\"]?([^,'\"\s]+)", cmd) or re.search(r"(?:^|\s)server\s*=\s*(\S+)", cmd)
            target = m.group(1) if m else None
            if not target:
                try:
                    words = shlex.split(cmd)
                except ValueError:
                    words = cmd.split()
                words = [w for w in words if not w.startswith("-") and "=" not in w]
                interp = {"python", "python3", "python2", "sh", "bash", "timeout", "stdbuf", "exec", "su", "sudo"}
                rest = [w for w in words if w.split("/")[-1] not in interp and not w.isdigit()]
                target = rest[0] if rest else None
            if target and not re.search(r"(?i)socat|xinetd|nsjail|docker|supervisord|tail|sleep", target):
                return target.rstrip(";").split("/")[-1]
        return None


def _add(items: list, value, where: str) -> None:
    if value and all(v != value for v, _ in items):
        items.append((value, where))


def _flag_paths(text: str, where: str, out: Deploy) -> None:
    for m in re.finditer(r"(?im)^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*(.+)$", text):
        parts = m.group(1).split()
        if len(parts) >= 2 and any("flag" in p.lower() for p in parts[:-1]):
            dst = parts[-1]
            src = next(p for p in parts[:-1] if "flag" in p.lower())
            _add(out.flags, dst + (src.split("/")[-1] if dst.endswith("/") else ""), where)
    for m in re.finditer(r"(?i)(?:>|>>|tee\s+)\s*(/[\w./-]*flag[\w.-]*)", text):
        _add(out.flags, m.group(1), where)
    for m in re.finditer(r"(?i)(?:mv|cp)\s+\S*flag\S*\s+(/[\w./-]+)", text):
        _add(out.flags, m.group(1), where)


def _socat(text: str, where: str, out: Deploy) -> None:
    for m in re.finditer(r"socat\s[^\n]*", text):
        line = m.group(0).strip().rstrip("\"'],")
        port = re.search(r"(?i)TCP\d?-LISTEN:(\d+)", line)
        if port:
            _add(out.ports, int(port.group(1)), where)
        _add(out.runs, line, where)


def parse_dockerfile(text: str, where: str, out: Deploy) -> None:
    text = re.sub(r"\\\r?\n", " ", text)
    for m in re.finditer(r"(?im)^\s*FROM\s+(\S+)", text):
        out.base = m.group(1)
    for m in re.finditer(r"(?im)^\s*EXPOSE\s+(.+)$", text):
        for p in re.findall(r"\d+", m.group(1)):
            _add(out.ports, int(p), where)
    for m in re.finditer(r"(?im)^\s*USER\s+(\S+)", text):
        out.user = m.group(1)
    for m in re.finditer(r"(?im)^\s*(CMD|ENTRYPOINT)\s+(.+)$", text):
        body = m.group(2).strip()
        try:
            cmd = " ".join(json.loads(body)) if body.startswith("[") else body
        except ValueError:
            cmd = body
        if "socat" in cmd:
            _socat(cmd, where, out)
        else:
            _add(out.runs, cmd, where)
    for m in re.finditer(r"(?im)^\s*RUN\s+(.+)$", text):
        if "socat" in m.group(1) and "LISTEN" in m.group(1):
            _socat(m.group(1), where, out)
    _flag_paths(text, where, out)
    if _WEB.search(" ".join(c for c, _ in out.runs) + " " + out.base):
        out.web = True


def parse_compose(text: str, where: str, out: Deploy) -> None:
    for m in re.finditer(r"""(?m)^\s*-\s*["']?(?:[\d.]+:)?(\d+):(\d+)""", text):
        _add(out.ports, int(m.group(1)), where)
    for m in re.finditer(r"(?im)^\s*(?:command|entrypoint)\s*:\s*(.+)$", text):
        _add(out.runs, m.group(1).strip().strip("\"'"), where)
    for m in re.finditer(r"(?im)\bFLAG\w*\s*[=:]\s*['\"]?([^\s'\"]+)", text):
        _add(out.flags, f"환경 변수 {m.group(0).split('=')[0].split(':')[0].strip()} (값: {m.group(1)})", where)


def parse_xinetd(text: str, where: str, out: Deploy) -> None:
    port = re.search(r"(?im)^\s*port\s*=\s*(\d+)", text)
    if port:
        _add(out.ports, int(port.group(1)), where)
    server = re.search(r"(?im)^\s*server\s*=\s*(\S+)", text)
    args = re.search(r"(?im)^\s*server_args\s*=\s*(.+)$", text)
    if server:
        _add(out.runs, f"server = {server.group(1)}" + (f" {args.group(1).strip()}" if args else ""), where)


def parse_script(text: str, where: str, out: Deploy) -> None:
    _socat(text, where, out)
    _flag_paths(text, where, out)
    for m in re.finditer(r"(?m)^\s*(?:exec\s+)?((?:python3?|node|gunicorn|uvicorn|flask|php)\s[^\n]+)", text):
        _add(out.runs, m.group(1).strip(), where)
    if _WEB.search(text):
        out.web = True


def parse_files(files: dict) -> Deploy:
    """{상대 경로: 글자} → Deploy. 이름으로 종류를 정한다."""
    out = Deploy()
    for rel, text in files.items():
        name = rel.replace("\\", "/").split("/")[-1].lower()
        if "compose" in name and name.endswith((".yml", ".yaml")):
            parse_compose(text, rel, out)
        elif "dockerfile" in name:
            parse_dockerfile(text, rel, out)
        elif "xinetd" in name:
            parse_xinetd(text, rel, out)
        else:
            parse_script(text, rel, out)
    return out


def lines(d: Deploy) -> list[str]:
    """AGENTS.md·화면에 적을 줄 (앞에 '- ' 없이)."""
    out = []
    if d.base:
        out.append(f"이미지: {d.base}" + (f", 사용자 {d.user}" if d.user else ""))
    for port, where in d.ports:
        out.append(f"포트: {port} ({where})")
    for cmd, where in d.runs[:4]:
        out.append(f"실행: `{cmd[:160]}` ({where})")
    for path, where in d.flags:
        out.append(f"플래그 위치: {path} ({where})")
    return out
