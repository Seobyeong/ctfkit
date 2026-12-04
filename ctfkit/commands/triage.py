"""ctfkit triage: 파일 하나를 받아 "처음에 해 볼 것들" 을 한 번에 돌리고 요약한다.

파일 문제를 받으면 보통 형식 확인 → 플래그 문자열 검색 → 숨은 파일 → ZIP 내용 → 메타데이터 →
(실행 파일이면) 보호 기법 순으로 명령을 여러 번 실행한다. AI 에이전트에게는 그 한 번 한 번이
왕복(결과를 읽고 다음 명령을 정하는 과정)이라 비용이 크다. triage 는 이 순서를 한 번의 호출로 묶는다.

새로 분석하는 것은 없다. forensic / exif / binfmt / pwn / auto 엔진의 함수를 불러 결과만 모은다.
설치된 외부 도구(file, strings, exiftool, binwalk, zsteg, checksec, tshark)가 있으면 함께 돌리고, 출력에서
플래그와 눈에 띄는 줄만 추린다. 외부 도구가 낸 결과는 항목 이름에 도구 이름을 붙여 구분한다 (예: "binwalk").
"""

import os
import re
import zipfile

from ctfkit import external, source

from ctfkit.commands.forensic import _read_file, find_embedded, identify
from ctfkit.console import is_quiet, log, preview
from ctfkit.flags import compile_flag_pattern, embedded_pattern, is_placeholder
from ctfkit.registry import TransformError

# 한 번의 호출이 끝없이 커지지 않게 하는 상한들
MAX_MEMBERS = 50                 # ZIP 에서 열어 볼 항목 수
MAX_MEMBER_SIZE = 1024 * 1024    # 이보다 큰 항목은 내용을 읽지 않는다 (압축 폭탄 방지)
MAX_AUTO_SIZE = 4096             # 이보다 작은 글자 데이터만 auto 로 디코딩을 시도한다
MAX_LIST = 8                     # 목록(ZIP 항목, EXIF 태그, 숨은 파일)을 몇 줄까지 보여 줄지
MAX_EMBEDDED_TEXT = 20           # 바이너리 안의 인코딩된 글자 조각을 몇 개까지 해독해 볼지
MIN_EMBEDDED_TEXT = 16           # 이보다 짧은 글자 조각은 해독하지 않는다
MAX_XOR_SIZE = 1024 * 1024       # 반복 키 XOR 을 시도할 파일 크기 상한

GUI_HINTS = {
    "triage": {
        "label": "파일 한 번에 분석",
        "order": 5,
        "group": "시작",
        "desc": "형식·플래그·숨은 파일·ZIP 내용·메타데이터·보호 기법을 한 번에 요약합니다.",
        "actions": {},
        "fields": {
            "file": {"label": "파일", "kind": "file"},
            "flag": {"label": "플래그 정규식"},
            "json": {"label": "JSON 으로 출력"},
            "no_external": {"label": "외부 도구 쓰지 않기"},
        },
    },
}


def register(subparsers):
    p = subparsers.add_parser("triage", help="파일을 한 번에 분석해 요약 (형식·플래그·숨은 파일·보호 기법)")
    p.add_argument("file", help="분석할 파일")
    p.add_argument("--flag", metavar="REGEX", help="플래그 정규식 (기본: DH{...} 등)")
    p.add_argument("--json", action="store_true", help="결과를 JSON 한 줄로 출력 (프로그램·에이전트가 읽기 좋게)")
    p.add_argument("--no-external", action="store_true",
                   help="설치된 외부 도구(binwalk, exiftool 등)를 쓰지 않고 내장 분석만")
    p.set_defaults(func=_run)


class Report:
    """분석 결과를 모으는 통. 플래그는 (값, 찾은 곳) 으로, 나머지는 '이름: 값' 줄로 쌓는다."""

    def __init__(self, pattern):
        self.pattern = pattern
        self.fmt: str | None = None   # 판별한 파일 형식 (모르면 None)
        self.flags: list[tuple[str, str]] = []
        self.items: list[tuple[str, str]] = []
        self.missing: list[str] = []  # 이 파일에 쓸모 있었을 텐데 설치되지 않은 외부 도구
        self.source = None            # 소스 코드면 source.SourceInfo
        self.recovered = None         # 모양을 바꿔 숨긴 파일을 되살렸으면 recover.Recovered
        self.brief = None             # 파이썬 소스면 brief.SourceBrief (성립하지 않는 공격·후보)
        # 플래그 → 근거 한 줄. 에이전트가 ctfkit 의 답을 다시 확인하느라 같은 일을 반복하지 않게, 어디서 어떻게 나왔는지 보여 준다
        self.evidence: dict[str, str] = {}
        self.placeholders: list[str] = []   # 플래그 모양이지만 형식 예시라 무시한 것 (flag{...})
        # 실제로 돌린 검사의 이름 (범위까지 적는다). 플래그를 못 찾았을 때 에이전트가 같은 검사를 다시 하지 않게
        # AGENTS.md 에 "확인함" 으로 적는다. 돌리지 않은 검사는 적지 않는다 (모름이 기본값)
        self.checked: list[str] = []

    def add(self, key: str, value: str) -> None:
        self.items.append((key, value))

    def check(self, name: str) -> None:
        if name not in self.checked:
            self.checked.append(name)

    @property
    def lines(self) -> list[str]:
        return [f"{key}: {value}" for key, value in self.items]

    def to_json(self) -> str:
        import json

        return json.dumps({
            "flags": [{"flag": flag, "where": where} for flag, where in self.flags],
            "info": dict(self.items),
        }, ensure_ascii=False, separators=(",", ":"))

    def scan(self, data: bytes, where: str) -> bool:
        """data 에서 플래그를 찾아 기록한다. 하나라도 찾았으면 True."""
        found = False
        for match in self.pattern.finditer(data):
            flag = match.group(0).decode("ascii", "replace")
            if is_placeholder(flag):
                if flag not in self.placeholders:
                    self.placeholders.append(flag)
                continue
            found = True
            if all(flag != seen for seen, _ in self.flags):
                self.flags.append((flag, where))
                self.evidence[flag] = context(data, match.start(), match.end())
        return found

    def try_decode(self, data: bytes, where: str) -> None:
        """플래그가 안 보이는 짧은 글자 데이터면 auto 엔진으로 디코딩해 본다."""
        text = data.strip()
        if not text or len(text) > MAX_AUTO_SIZE or not _is_text(text):
            return
        from ctfkit.engine import search   # 필요할 때만 불러온다 (변환 전체를 import 하므로 무겁다)

        self.check(CHECK_AUTO)
        # 깊이는 auto 와 같게 둔다. 4 였을 때 다섯 겹 인코딩을 start 가 풀지 못했다 (에이전트 벤치마크에서 발견)
        results = search(text, flag_pattern=self.pattern.pattern.decode())
        if results and results[0].flag and not is_placeholder(results[0].flag):
            path = "→".join(step.transform for step in results[0].steps)
            flag = results[0].flag.decode("ascii", "replace")
            if all(flag != seen for seen, _ in self.flags):
                self.flags.append((flag, f"{where} ({path})"))
                self.evidence[flag] = f"원문 {preview(text, 40)} 을 {path} 순서로 풀어 나온 글자 안에 그대로 있음"
                # 키가 있는 단계(비즈네르·시저·XOR)는 키를 적는다. 키가 안 보이면 에이전트가 키를 직접 다시 구했다
                # (모의 비즈네르 문제에서 ctfkit 이 플래그를 냈는데도 비용 -6% 에 그친 이유)
                keys = [f"{step.transform} 키 {step.key}" for step in results[0].steps if step.key is not None]
                if keys:
                    self.evidence[flag] += f" ({', '.join(keys)})"
                    plain = results[0].steps[-1].output
                    if isinstance(plain, bytes) and len(plain) > 60:
                        self.evidence[flag] += ", " + plain_evidence(
                            text.decode("latin-1") if isinstance(text, bytes) else text,
                            plain.decode("latin-1"), flag)


READ_WINDOW = 40        # 읽히는지 볼 글자 수 (바이그램은 짧으면 흔들린다)
READ_MIN_BIGRAM = -3.0  # 영어 문장 약 -2.5, 무작위 글자 -4.4


def plain_evidence(original: str, plain: str, flag: str) -> str:
    """푼 글을 근거로 보일 때, 처음 60글자 대신 '읽히기 시작하는 곳' 과 '플래그 앞뒤' 를 보인다.

    문제 파일은 암호문 앞에 평문 머리말(예: 'my encrypted sentence > ')을 붙이는 일이 많다. 통째로 풀면 머리말이
    깨진 글자가 되고, 그 깨진 앞부분만 근거로 보이면 에이전트는 답을 믿지 못하고 직접 다시 푼다
    (층계 그림: 실제 문제 c1fcbc 에서 3번 모두 1~4층계 더 씀). 깨진 앞부분은 원문의 어느 글자와 대응하는지 함께 적는다.
    """
    from ctfkit.ngram import bigram_score

    start = None
    for i in range(0, max(1, len(plain) - READ_WINDOW + 1), 2):
        if bigram_score(plain[i:i + READ_WINDOW].encode("ascii", "ignore")) >= READ_MIN_BIGRAM:
            start = i
            break
    parts = []
    if start:
        parts.append(f"앞 {start}글자는 읽히지 않음 (원문 {original[:start]!r} 자리: 암호화되지 않은 머리말이면 "
                     f"이렇게 깨진다), {start}글자째부터 {plain[start:start + 50]!r}")
    elif start == 0:
        parts.append(f"처음부터 읽힘 {plain[:50]!r}")
    at = plain.find(flag)
    if at >= 0:
        parts.append(f"플래그 앞 {plain[max(0, at - 40):at]!r} 바로 뒤에 플래그")
    return ", ".join(parts)


CONTEXT = 16   # 근거로 보여 줄 플래그 앞뒤 바이트 수

# "확인함" 에 적는 검사 이름. 에이전트가 무엇을 다시 하지 않아도 되는지 알 수 있게 범위를 함께 적는다
CHECK_SCAN = "플래그 형식 검색 (원본 바이트 전체, 1바이트 문자. strings | grep 과 같음)"
CHECK_AUTO = f"auto 디코딩 (ctfkit auto 와 같은 탐색, {MAX_AUTO_SIZE}바이트 이하 글자)"
CHECK_RECOVER = "숨긴 파일 머리 복원 (hex·base64 로 적은 것, 바이트마다 같은 키로 XOR·더하기, 뒤집기)"
CHECK_EMBEDDED = "숨은 파일 시그니처 (파일 중간에 붙은 PNG·ZIP 등)"
CHECK_HEX_KEYS = "글자 속 hex 덩어리의 한 바이트 키 255가지 (빼기·XOR)"
CHECK_PIECES = f"바이너리 안 base64·hex 모양 조각 auto 디코딩 (앞 {MAX_EMBEDDED_TEXT}개)"
CHECK_XOR = "파일 전체 XOR 키 추정 (한 바이트·반복 키, 상위 3개)"
CHECK_UTF16 = "UTF-16LE 글자 속 플래그 검색 (내장, strings -el 과 같음)"
CHECK_LSB = "이미지 LSB 1비트 (rgb·r·g·b·bgr·rgba 순서, 위에서부터. forensic lsb 와 같음)"
CHECK_7BIT = "7비트로 압축한 글자 속 플래그 검색 (ESE 데이터베이스·SMS 등)"
CHECK_ZIP = "ZIP 항목 본문 검색"
CHECK_EXIF = "EXIF 태그"
CHECK_EXTERNAL = {"strings": "strings -el (UTF-16 문자열)", "exiftool": "exiftool 메타데이터",
                  "binwalk": "binwalk", "zsteg": "zsteg (PNG·BMP LSB)"}


def context(data: bytes, start: int, end: int) -> str:
    """플래그가 데이터 안에 실제로 있다는 근거: 위치와 앞뒤 바이트."""
    before = data[max(0, start - CONTEXT):start]
    after = data[end:end + CONTEXT]
    return f"{start} 바이트 위치, 앞 {before!r} / 뒤 {after!r}"


def _is_text(data: bytes) -> bool:
    """사람이 읽는 글자인가. ASCII 이거나, UTF-8 로 읽히고 보이는 글자로만 되어 있으면 (한글 주석·출력이 있는 소스).

    예전에는 ASCII 만 받아서, 한글이 한 글자라도 있는 소스는 '알 수 없음' 이 되어 제외·후보 분석을 통째로 건너뛰었다
    (12/04 출제 모드로 만든 서버 문제를 start 에 넣다가 발견).
    """
    if all(0x20 <= b <= 0x7E or b in b"\r\n\t" for b in data):
        return True
    for cut in range(4):   # 앞 4096 바이트만 볼 때 마지막 글자가 잘렸을 수 있다
        try:
            text = data[:len(data) - cut].decode("utf-8")
            break
        except UnicodeDecodeError:
            continue
    else:
        return False
    return all(ch.isprintable() or ch in "\r\n\t\ufeff" for ch in text)


def _shorten(items: list[str]) -> str:
    """목록을 MAX_LIST 개까지만 잇고, 나머지는 개수로 줄인다."""
    shown = ", ".join(items[:MAX_LIST])
    return shown if len(items) <= MAX_LIST else f"{shown} 외 {len(items) - MAX_LIST}개"


# ---------------------------------------------------------------- 분석 단계

def _check_zip(path: str, report: Report) -> None:
    """ZIP 항목을 풀어 플래그를 찾는다. zipfile 은 앞에 다른 데이터가 붙은 파일(PNG+ZIP)도 읽는다."""
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError):
        return
    with zf:
        infos = zf.infolist()
        names, locked = [], 0
        for info in infos[:MAX_MEMBERS]:
            names.append(f"{info.filename}({info.file_size})")
            if info.is_dir() or info.file_size > MAX_MEMBER_SIZE:
                continue
            if info.flag_bits & 0x1:
                locked += 1
                continue
            try:
                content = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError):
                continue
            where = f"ZIP:{info.filename}"
            if not report.scan(content, where):
                report.try_decode(content, where)
    if names:
        report.check(CHECK_ZIP)
        report.add("ZIP", _shorten(names))
    if locked:
        report.add("ZIP 암호", f"{locked}개 항목이 암호로 잠김")


def _check_exif(data: bytes, report: Report) -> None:
    from ctfkit import exif

    try:
        tags = exif.parse_exif(data)
    except (TransformError, ValueError, IndexError):
        return
    except Exception:   # 손상된 EXIF 가 요약 전체를 막지 않게 한다
        return
    if tags:
        report.check(CHECK_EXIF)
    for name, value in tags:
        report.scan(str(value).encode("utf-8", "replace"), f"EXIF:{name}")
    if tags:
        report.add("EXIF", _shorten([f"{name}={preview(str(value).encode('utf-8', 'replace'), 40)}"
                                     for name, value in tags]))


def executable_end(data: bytes) -> int | None:
    """ELF·PE 가 헤더에 적은 자신의 끝 (섹션·세그먼트가 차지하는 마지막 바이트). 실행 파일이 아니거나 읽을 수 없으면 None."""
    try:
        if data[:4] == b"\x7fELF":
            is64, order = data[4] == 2, "little" if data[5] == 1 else "big"

            def num(off, size):
                return int.from_bytes(data[off:off + size], order)
            if is64:
                phoff, shoff, phentsize, phnum, shentsize, shnum = num(0x20, 8), num(0x28, 8), num(0x36, 2), \
                    num(0x38, 2), num(0x3A, 2), num(0x3C, 2)
            else:
                phoff, shoff, phentsize, phnum, shentsize, shnum = num(0x1C, 4), num(0x20, 4), num(0x2A, 2), \
                    num(0x2C, 2), num(0x2E, 2), num(0x30, 2)
            end = shoff + shentsize * shnum
            for i in range(phnum):
                base = phoff + i * phentsize
                offset, filesz = (num(base + 8, 8), num(base + 0x20, 8)) if is64 else (num(base + 4, 4), num(base + 0x10, 4))
                end = max(end, offset + filesz)
            return end if 0 < end <= len(data) else None
        if data[:2] == b"MZ":
            pe = int.from_bytes(data[0x3C:0x40], "little")
            if data[pe:pe + 4] != b"PE\x00\x00":
                return None
            count = int.from_bytes(data[pe + 6:pe + 8], "little")
            table = pe + 24 + int.from_bytes(data[pe + 20:pe + 22], "little")
            end = table + 40 * count
            for i in range(count):
                base = table + 40 * i
                end = max(end, int.from_bytes(data[base + 20:base + 24], "little")
                          + int.from_bytes(data[base + 16:base + 20], "little"))
            return end if 0 < end <= len(data) else None
    except (IndexError, ValueError):
        return None
    return None


def _check_binary(data: bytes, report: Report) -> None:
    from ctfkit import binfmt
    from ctfkit.commands.pwn import elf_protections

    try:
        info = binfmt.parse(data)
    except (TransformError, ValueError, IndexError):
        return
    except Exception:   # 손상된 헤더가 요약 전체를 막지 않게 한다
        return
    report.add("실행 파일", f"{info.fmt} {info.bits}-bit {info.machine} ({info.kind})")
    if info.fmt == "ELF":
        report.add("보호 기법", ", ".join(value if name in value else f"{name} {value}"
                                      for name, value in elf_protections(info)))
    funcs = [s.name for s in info.symbols if s.kind == "FUNC" and s.name]
    if funcs:
        report.add("함수", _shorten(funcs))


# ---------------------------------------------------------------- 외부 도구 (설치돼 있을 때만)

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# exiftool 태그 중 문제 출제자가 무언가를 숨기는 곳. 파일 크기·날짜 같은 기본 태그는 보여 주지 않는다
_EXIF_INTERESTING = ("comment", "description", "author", "artist", "creator", "title", "subject",
                     "keyword", "copyright", "warning", "text", "flag", "secret", "password", "hint")
_PROTECTION = re.compile(rb"(?:Full|Partial|No) RELRO|No canary found|Canary found|NX (?:enabled|disabled)"
                         rb"|No PIE|PIE enabled", re.IGNORECASE)
_PCAP_MAGIC = (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1",
               b"\x0a\x0d\x0d\x0a")


def _tools_for(data: bytes, report: Report) -> list[str]:
    """이 파일에 돌려 볼 외부 도구. 글자 파일에는 돌리지 않는다 (내장 검색과 auto 로 충분하다)."""
    if report.fmt == "글자 파일" or not data:
        return []
    tools = ["strings", "exiftool", "binwalk"]
    if report.fmt is None:
        tools.insert(0, "file")
    if data[:8] == b"\x89PNG\r\n\x1a\n" or data[:2] == b"BM":
        tools.append("zsteg")
    if data[:4] == b"\x7fELF" and not any(key == "보호 기법" for key, _ in report.items):
        tools.append("checksec")   # 내장 파서가 읽지 못한 ELF 만
    if data[:4] in _PCAP_MAGIC:
        tools.append("tshark")
    return tools


def _lines(result) -> list[str]:
    return [_ANSI.sub("", line).rstrip() for line in result.text.splitlines() if line.strip()]


def _ext_file(path: str, report: Report) -> None:
    result = external.run("file", ["-b", path])
    if result.usable:
        line = _lines(result)[0][:100]
        if line != "data":   # file 도 모르는 형식이면 "data" 라고만 한다. 덧붙일 정보가 없다
            report.add("형식(file)", line)


def _ext_strings(path: str, report: Report) -> None:
    # 내장 검색은 1바이트 문자만 본다. 윈도 프로그램·문서에 흔한 UTF-16LE 문자열은 strings -el 로 찾는다
    result = external.run("strings", ["-a", "-el", path])
    if result.usable:
        report.check(CHECK_EXTERNAL["strings"])
        report.scan(result.output, "strings -el (UTF-16)")


def _ext_exiftool(path: str, report: Report) -> None:
    result = external.run("exiftool", ["-S", path])
    if not result.usable:
        return
    report.check(CHECK_EXTERNAL["exiftool"])
    report.scan(result.output, "exiftool")
    shown = []
    for line in _lines(result):
        tag, _, value = line.partition(":")
        if value.strip() and any(word in tag.lower() for word in _EXIF_INTERESTING):
            shown.append(f"{tag.strip()}={value.strip()[:40]}")
    if shown:
        report.add("exiftool", _shorten(shown))


def _ext_binwalk(path: str, report: Report) -> None:
    result = external.run("binwalk", [path])
    if not result.usable:
        return
    report.check(CHECK_EXTERNAL["binwalk"])
    found = []
    for line in _lines(result):
        m = re.match(r"\s*(\d+)\s+0x([0-9A-Fa-f]+)\s+(.+)", line)
        if m and int(m.group(1)) > 0:   # 0 은 파일 자신
            found.append(f"{int(m.group(1)):#x} {m.group(3).split(',')[0].strip()[:40]}")
    if found:
        report.add("binwalk", _shorten(found))


def _ext_zsteg(path: str, report: Report) -> None:
    result = external.run("zsteg", [path])
    if not result.usable:
        return
    report.check(CHECK_EXTERNAL["zsteg"])
    report.scan(_ANSI.sub("", result.text).encode("utf-8", "replace"), "zsteg")
    files = [line.strip()[:60] for line in _lines(result) if " file: " in line]
    if files:
        report.add("zsteg", _shorten(files))


def _ext_checksec(path: str, report: Report) -> None:
    result = external.run("checksec", [f"--file={path}"])
    if result.usable:
        found = list(dict.fromkeys(m.group(0).decode() for m in _PROTECTION.finditer(result.output)))
        if found:
            report.add("보호 기법(checksec)", ", ".join(found))


def _ext_tshark(path: str, report: Report) -> None:
    result = external.run("tshark", ["-r", path, "-q", "-z", "io,phs"])
    if not result.usable:
        return
    protocols = []
    for line in _lines(result):
        m = re.match(r"\s*([\w.-]+)\s+frames:(\d+)", line)
        if m and m.group(1) not in ("eth", "frame", "ip", "ipv6", "sll", "null"):
            protocols.append(f"{m.group(1)}({m.group(2)})")
    if protocols:
        report.add("프로토콜(tshark)", _shorten(list(dict.fromkeys(protocols))))


_EXTERNAL = {
    "file": _ext_file, "strings": _ext_strings, "exiftool": _ext_exiftool, "binwalk": _ext_binwalk,
    "zsteg": _ext_zsteg, "checksec": _ext_checksec, "tshark": _ext_tshark,
}


def _check_external(path: str, data: bytes, report: Report) -> None:
    """이 파일에 맞는 외부 도구를 돌린다. 없는 도구는 report.missing 에 적어 설치 안내에 쓴다."""
    if external.disabled():
        return
    for name in _tools_for(data, report):
        if external.find(name) is None:
            report.missing.append(name)
            continue
        try:
            _EXTERNAL[name](path, report)
        except Exception:   # 처음 보는 출력 형식이 요약 전체를 막지 않게 한다
            continue


# 제외된 공격 → 그 공격에 쓰는 명령 (제외되면 다음 걸음에서 뺀다)
_EXCLUDED_TIPS = {
    "CBC 비트 플립": "crypto cbc-flip",
    "nc 접속 클라이언트": "template remote",
    "비너 (작은 d)": "rsa wiener",
}


def next_steps(fmt: str | None, path: str = "<파일>", src=None, recovered=None, brief=None) -> list[str]:
    """플래그를 못 찾았을 때, 형식에 따라 다음에 해 볼 명령 목록.

    src 는 소스 코드의 분석 결과(source.SourceInfo)다. 소스는 플래그가 서버에 있어 strings 검색이 쓸모없으므로,
    분야에 맞는 명령이 있으면 그것만 제안한다.
    """
    if recovered is not None:
        return [f"forensic recover {path} -o out{recovered.ext}"]
    if src is not None and (src.tips or src.remote):
        tips = list(src.tips)
        if src.remote and src.lang in ("Python", "SageMath"):
            # 실전 기록 1·3: 서버 소스를 주고 nc 로 접속하게 하는 문제가 많다
            tips.insert(0, f"template remote {path} --host HOST --port PORT")
        if brief is not None:
            # 성립하지 않는 공격의 명령은 빼고, 전제 조건이 보이는 공격의 명령을 앞에 둔다
            dropped = {v.tip.split(" --")[0] for v in brief.excluded if v.tip}
            dropped |= {_EXCLUDED_TIPS[v.attack] for v in brief.excluded if v.attack in _EXCLUDED_TIPS}
            first = [v.tip.replace(brief.name, path) for v in brief.candidates if v.tip]
            tips = [t for t in dict.fromkeys(first + tips) if not any(t.startswith(d) for d in dropped)]
        if tips:
            return tips
    fmt = fmt or ""
    tips = []
    if "이미지" in fmt:
        tips.append(f"forensic lsb {path}")
    if "ELF" in fmt:
        tips.append(f"template pwn {path}")   # 보호 기법·아키텍처가 채워진 pwntools 뼈대
    if "ELF" in fmt or "PE" in fmt:
        tips.append(f"rev disasm {path}")
    if "ELF" in fmt:
        # 윈도 PE 는 CTF 에서 대부분 리버싱이다 (실전 기록 5: strcmp 로 입력을 비교하는 PE 에 pwn rop 을 권했다)
        tips.append(f"pwn rop {path}")
    tips.append(f"forensic strings {path} --grep <정규식>")
    return tips


# ---------------------------------------------------------------- 실행

def compile_pattern(flag: str | None):
    """--flag 값을 정규식으로. 파일 안에서 찾으므로 기본값은 단어 경계를 요구하지 않는 형식이다."""
    try:
        return compile_flag_pattern(flag or embedded_pattern())
    except ValueError as e:
        raise TransformError(str(e)) from e


def analyze(path: str, pattern, inspect_zip: bool = True, use_external: bool = True) -> Report:
    """파일 하나를 분석해 Report 로 돌려준다. 출력은 하지 않는다 (triage 와 start 가 함께 쓴다).

    inspect_zip=False 면 ZIP 항목을 열어 보지 않는다. start 는 압축 파일을 직접 풀어 안의 파일을 하나씩
    분석하므로, 같은 내용을 두 번 보지 않게 끈다.
    use_external=False 면 외부 도구를 쓰지 않는다 (CTFKIT_NO_EXTERNAL=1 과 같다).
    """
    data = _read_file(path)
    report = Report(pattern)

    fmt = identify(data)
    if fmt is None and data.strip() and _is_text(data[:4096]):
        fmt = "글자 파일"   # 매직 바이트는 없지만 사람이 읽을 수 있는 내용
    report.fmt = fmt
    report.add("형식", f"{fmt or '알 수 없음'} ({len(data)} 바이트)")
    if fmt == "글자 파일":
        report.source = source.analyze(data.decode("utf-8", "replace"), os.path.basename(path))
    if report.source is not None:
        report.add("소스", report.source.lang)
        if report.source.clues:
            report.add("단서", ", ".join(report.source.clues))
        if report.source.lang == "Python":
            from ctfkit import brief

            report.brief = brief.analyze_source(data.decode("utf-8", "replace"), os.path.basename(path))
            if report.brief is not None:
                if report.brief.excluded:
                    report.add("제외", ", ".join(dict.fromkeys(v.attack for v in report.brief.excluded)))
                if report.brief.candidates:
                    report.add("후보", ", ".join(dict.fromkeys(v.attack for v in report.brief.candidates)))
    elif fmt == "글자 파일":
        report.add("내용", preview(data.strip(), 80))

    # 소스 코드는 디코딩하지 않는다. 코드는 인코딩된 글자가 아니고, 엉뚱한 플래그를 만들 수 있다
    report.check(CHECK_SCAN)
    if not report.scan(data, "파일 본문") and report.source is None:
        report.try_decode(data, "파일 본문")
    if not report.flags and fmt != "글자 파일":
        _scan_wide_and_packed(data, report)

    # hex 로 적었거나 바이트마다 XOR 한 파일: 크기와 관계없이 머리(매직 바이트)로 되살린다
    if fmt in (None, "글자 파일") and report.source is None:
        from ctfkit import recover

        report.recovered = recover.recover(data)
        if report.recovered is None:
            report.check(CHECK_RECOVER)
        else:
            report.add("복원", report.recovered.describe())
            report.scan(report.recovered.data, f"복원한 {report.recovered.fmt}")

    # 글자 속 hex 덩어리를 바이트로 바꿔 한 바이트 키(더하기·XOR)를 모두 풀어 본다 (출력 파일에 hex 로 적은 바이트 시저)
    if not report.flags and report.source is None and fmt in (None, "글자 파일"):
        _try_hex_byte_keys(data, report)

    # 형식을 모르는 바이너리: 안에 박힌 인코딩 글자 조각을 해독하고, 그래도 없으면 반복 키 XOR 을 풀어 본다
    if not report.flags and report.recovered is None and report.source is None and fmt != "글자 파일":
        _decode_embedded_text(data, report)
        if not report.flags and fmt is None:
            _try_repeating_xor(data, report)
    if report.placeholders:
        report.add("무시", ", ".join(report.placeholders) + " (형식 예시로 보고 플래그에서 뺐다)")

    embedded = find_embedded(data)
    end = executable_end(data)
    if end is not None:
        # 실행 파일(커널 이미지, 에뮬레이터 등) 안의 JPEG·GZIP 시그니처는 대부분 코드·데이터 속 우연이다.
        # 실행 파일이 끝난 뒤에 붙은 것만 "숨은 파일" 로 본다
        embedded = [(off, name) for off, name in embedded if off >= end]
    if not embedded:
        report.check(CHECK_EMBEDDED)
    else:
        report.add("숨은 파일", _shorten([f"{off:#x} {name}" for off, name in embedded]))

    if inspect_zip and ((fmt or "").startswith("ZIP") or any(name == "ZIP" for _, name in embedded)):
        _check_zip(path, report)
    if data[:3] == b"\xff\xd8\xff" or data[:2] in (b"II", b"MM"):
        _check_exif(data, report)
    if not report.flags and (data[:8] == b"\x89PNG\r\n\x1a\n" or data[:2] == b"BM"):
        _check_lsb(path, report)
    if data[:4] == b"\x7fELF" or data[:2] == b"MZ":
        _check_binary(data, report)
    if use_external:
        _check_external(path, data, report)
    return report


MAX_LSB_PIXELS = 4_000_000   # 이보다 큰 이미지는 LSB 를 자동으로 보지 않는다
_LSB_ORDERS = ("rgb", "r", "g", "b", "bgr", "rgba")
_BIT_TABLE = bytes(48 + (b & 1) for b in range(256))     # 바이트 → '0'/'1'


def _check_lsb(path: str, report: Report) -> None:
    """PNG·BMP 의 최하위 1비트를 채널 순서 몇 가지로 읽어 플래그를 찾는다 (forensic lsb 를 자동으로).

    평가용 스테가노그래피 문제에서 에이전트는 start 다음에 forensic lsb 를 따로 불렀다 (왕복 1~2번).
    Pillow 가 없으면 하지 않는다. 비트는 위에서부터, 한 바이트를 큰 비트부터 채운다 (zsteg 의 b1,rgb,lsb,xy).
    """
    try:
        from PIL import Image
    except ImportError:
        return
    try:
        img = Image.open(path)
        if img.width * img.height > MAX_LSB_PIXELS:
            return
        img = img.convert("RGBA")
        raw = img.tobytes()
    except Exception:   # 손상된 이미지가 요약 전체를 막지 않게 한다
        return
    report.check(CHECK_LSB)
    planes = {c: raw[i::4] for i, c in enumerate("rgba")}
    for order in _LSB_ORDERS:
        if len(order) == 1:
            seq = planes[order]
        else:
            parts = [planes[c] for c in order]
            seq = bytearray(len(parts[0]) * len(parts))
            for i, p in enumerate(parts):
                seq[i::len(parts)] = p
            seq = bytes(seq)
        bits = seq.translate(_BIT_TABLE)
        n = len(bits) // 8 * 8
        if not n:
            continue
        data = int(bits[:n], 2).to_bytes(n // 8, "big")
        if report.scan(data, f"LSB 1비트 ({order})"):
            report.evidence[report.flags[-1][0]] = f"최하위 1비트를 {order} 순서로, 위에서부터 읽은 바이트 안에 그대로 있음"
            return


_WIDE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def _scan_wide_and_packed(data: bytes, report: Report) -> None:
    """1바이트 글자 검색이 놓치는 두 가지 저장 방식에서 플래그를 찾는다.

    UTF-16LE: 윈도 프로그램·문서·레지스트리에 흔하다. strings -el 이 없는 윈도에서도 찾도록 내장으로 한다.
    7비트 압축: ESE 데이터베이스(Windows Search 의 Windows.edb 등)는 짧은 글자를 7비트로 압축해 저장한다.
    평가용 문제에서 에이전트는 이 디코더를 직접 짜서 플래그를 찾았다.
    """
    from ctfkit import disk
    from ctfkit.flags import flag_prefixes

    report.check(CHECK_UTF16)
    for m in _WIDE_RUN.finditer(data):
        if report.scan(m.group().replace(b"\x00", b""), f"UTF-16LE 글자 ({m.start()} 바이트 위치)"):
            report.evidence[report.flags[-1][0]] = f"{m.start()} 바이트 위치의 UTF-16LE 글자 안에 그대로 있음"
    # 7비트 압축은 형식을 모르는 데이터와 ESE 에만 본다. PDF·이미지처럼 형식이 정해진 파일에는 이런 저장 방식이 없고,
    # 큰 파일이 많으면(디스크 이미지에서 꺼낸 PDF 수십 개) 시간이 늘어난다
    if report.flags or not (report.fmt is None or report.fmt.startswith("ESE")):
        return
    report.check(CHECK_7BIT)
    for pos, flag in disk.find_7bit(data, flag_prefixes(), report.pattern):
        if report.scan(flag, f"7비트 압축 글자 ({pos} 바이트 위치)"):
            report.evidence[report.flags[-1][0]] = f"{pos} 바이트 위치부터 7비트씩 풀어 나온 글자 안에 그대로 있음"


_ENCODED_RUN = re.compile(rb"[A-Za-z0-9+/=_-]{%d,}" % MIN_EMBEDDED_TEXT)


def _decode_embedded_text(data: bytes, report: Report) -> None:
    """바이너리 안의 base64·base32·hex 모양 글자 조각을 auto 엔진으로 해독해 본다 (strings + auto).

    플래그가 나와야만 기록하므로, 우연히 글자처럼 보이는 바이트가 있어도 결과가 바뀌지 않는다.
    """
    seen = []
    for match in _ENCODED_RUN.finditer(data):
        token = match.group(0)
        if token in seen or len(token) > MAX_AUTO_SIZE:
            continue
        seen.append(token)
        report.check(CHECK_PIECES)
        before = len(report.flags)
        report.try_decode(token, f"{match.start()} 바이트 위치의 글자")
        if len(report.flags) > before:
            return
        if len(seen) >= MAX_EMBEDDED_TEXT:
            return


_HEX_RUN = re.compile(rb"(?:[0-9a-fA-F]{2}){16,}")
MAX_HEX_TOKENS = 8


def _try_hex_byte_keys(data: bytes, report: Report) -> None:
    """hex 덩어리를 바이트로 바꾼 뒤 1~255 를 빼 보고(바이트 시저) XOR 해 본다. 플래그가 그대로 나올 때만 기록한다."""
    for count, match in enumerate(_HEX_RUN.finditer(data)):
        if count >= MAX_HEX_TOKENS:
            return
        raw = bytes.fromhex(match.group(0).decode())
        report.check(CHECK_HEX_KEYS)
        for k in range(1, 256):
            for how, table in (("뺐다 (바이트 시저)", bytes((i - k) % 256 for i in range(256))),
                               ("XOR 했다", bytes(i ^ k for i in range(256)))):
                plain = raw.translate(table)
                for m in report.pattern.finditer(plain):
                    flag = m.group(0).decode("ascii", "replace")
                    if is_placeholder(flag) or any(flag == seen for seen, _ in report.flags):
                        continue
                    report.flags.append((flag, f"{match.start()} 바이트 위치의 hex (한 바이트 키 {k})"))
                    report.evidence[flag] = (f"hex {len(raw)}바이트의 모든 바이트에서 {k} 를 {how}" if "시저" in how
                                             else f"hex {len(raw)}바이트를 {k} 로 {how}") + \
                        f", 255가지 중 플래그 형식이 나온 키. 앞 {plain[max(0, m.start() - 40):m.start()]!r}"
                if report.flags:
                    return


def _try_repeating_xor(data: bytes, report: Report) -> None:
    """형식을 모르는 바이너리를 반복 키 XOR 로 풀어 본다. 푼 결과에 플래그가 그대로 있을 때만 기록한다."""
    from ctfkit.transforms.xor import MULTIBYTE_MIN, Xor, _xor

    if not MULTIBYTE_MIN <= len(data) <= MAX_XOR_SIZE:
        return
    report.check(CHECK_XOR)
    for key_text in Xor().crack_keys(data, limit=3):
        key = bytes.fromhex(key_text[2:])
        plain = _xor(data, key)
        for match in report.pattern.finditer(plain):
            flag = match.group(0).decode("ascii", "replace")
            if is_placeholder(flag) or any(flag == seen for seen, _ in report.flags):
                continue
            report.flags.append((flag, f"파일 본문 (반복 키 XOR, 키 {key_text})"))
            report.evidence[flag] = (f"키 {key!r} ({len(key)}바이트) 로 XOR 한 결과의 {match.start()} 바이트 위치, "
                                     f"앞 {plain[max(0, match.start() - CONTEXT):match.start()]!r}")
        if report.flags:
            return


def _run(args):
    report = analyze(args.file, compile_pattern(args.flag), use_external=not args.no_external)
    found = bool(report.flags)
    if not found:
        report.add("다음", " / ".join(next_steps(report.fmt, args.file, report.source, report.recovered, report.brief)))

    if args.json:
        print(report.to_json())
        return 0 if found else 1

    if found:
        # 답만: --quiet 면 플래그만 한 줄씩
        for flag, where in report.flags:
            print(flag if is_quiet() else f"플래그: {flag}  [{where}]")
            if not is_quiet() and flag in report.evidence:
                print(f"  근거: {report.evidence[flag]}")
        if is_quiet():
            return 0
    else:
        log("[-] 플래그를 찾지 못했습니다. 아래 요약과 '다음' 줄을 참고하세요.")

    for line in report.lines:
        print(line)
    if report.missing:
        log("[i] " + external.install_hint(report.missing))
    # 종료 코드로도 알린다: 0 플래그 찾음 / 1 못 찾음 (요약은 두 경우 모두 출력한다)
    return 0 if found else 1
