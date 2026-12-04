"""이 문제 본 적 있음: 소스의 '모양' 지문으로 예전에 start 한 문제 중 닮은 것을 찾는다.

지문: 주석을 지우고 토큰으로 나눈 뒤, 변수 이름·문자열·숫자를 지워(종류만 남김) 4토큰씩 묶은 조각의 해시 집합.
암호·입출력에 쓰는 이름(getPrime, pow, AES, MODE_CBC, recv ...)과 언어 키워드는 남긴다. 그래서 변수 이름이나
값이 달라도 같은 방식으로 짠 소스는 닮게 나온다. 닮음 = 두 집합의 자카드 유사도 (교집합 / 합집합).

기록은 이 컴퓨터에만 둔다: ~/.ctfkit/history.jsonl (환경 변수 CTFKIT_HISTORY 로 바꾸고, none 이면 끔).
플래그는 적지 않는다. 적는 것: 시각, 작업 폴더, 파일 이름, 지문, 결과("RSA 페르마 로 풂" / "못 찾음"), 메모.
"""

import difflib
import json
import keyword
import os
import re
import time
import zlib

K = 4                 # 조각 길이 (토큰)
MIN_TOKENS = 30       # 이보다 짧은 소스는 지문이 의미 없다
SHOW = 0.6            # 이 이상 닮은 것만 보여 준다
MAX_HISTORY = 5000    # 기록 줄 수 상한 (넘으면 오래된 것부터 버림)

_KEEP = {
    # RSA·정수
    "getPrime", "getStrongPrime", "isPrime", "is_prime", "next_prime", "nextprime", "inverse", "invert", "pow", "gcd",
    "bytes_to_long", "long_to_bytes", "iroot", "isqrt", "crt", "phi", "lcm",
    # 블록·스트림 암호, 해시
    "AES", "DES", "DES3", "ARC4", "ChaCha20", "Salsa20", "Blowfish", "new", "encrypt", "decrypt", "pad", "unpad",
    "sha256", "sha1", "md5", "hashlib", "hmac", "xor", "strxor", "urandom", "get_random_bytes", "token_bytes",
    # 난수
    "random", "seed", "getrandbits", "randint", "randrange", "choice", "shuffle", "time", "srand", "rand",
    # 입출력·서버
    "input", "print", "open", "read", "write", "recv", "recvline", "recvuntil", "send", "sendline", "socket",
    "request", "flask", "route", "json", "loads", "dumps", "eval", "exec", "system", "subprocess",
    "printf", "scanf", "gets", "fgets", "read", "strcpy", "memcpy", "malloc", "free", "puts", "strcmp", "setvbuf",
    # 인코딩
    "b64encode", "b64decode", "hex", "fromhex", "encode", "decode", "ord", "chr", "zip", "range", "len",
}
_TOKEN = re.compile(r"[A-Za-z_]\w*|0x[0-9a-fA-F]+|\d+|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|==|!=|<=|>=|\*\*|<<|>>|//|\S")
_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*|(?<![\w\"'])#(?!include|define)[^\n]*", re.S)
_C_WORDS = {"int", "char", "void", "unsigned", "long", "short", "struct", "return", "if", "else", "for", "while",
            "sizeof", "const", "static", "include", "define", "do", "switch", "case", "break", "continue", "typedef"}


def tokens(text: str) -> list[str]:
    out = []
    for tok in _TOKEN.findall(_COMMENT.sub(" ", text)):
        if tok[0] in "\"'":
            out.append("S")
        elif tok[0].isdigit():
            value = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
            out.append(str(value) if value in (3, 65537) else "N" if value.bit_length() <= 16 else "NBIG")
        elif tok[0].isalpha() or tok[0] == "_":
            keep = tok in _KEEP or keyword.iskeyword(tok) or tok in _C_WORDS or tok.startswith("MODE_")
            out.append(tok if keep else "V")
        else:
            out.append(tok)
    return out


def fingerprint(text: str) -> set[int]:
    toks = tokens(text)
    if len(toks) < MIN_TOKENS:
        return set()
    return {zlib.crc32(" ".join(toks[i:i + K]).encode()) for i in range(len(toks) - K + 1)}


def similarity(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


# ---------------------------------------------------------------- 기록

def history_path() -> str | None:
    value = os.environ.get("CTFKIT_HISTORY")
    if value and value.lower() == "none":
        return None
    return value or os.path.join(os.path.expanduser("~"), ".ctfkit", "history.jsonl")


def load() -> list[dict]:
    path = history_path()
    if not path or not os.path.exists(path):
        return []
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                row = json.loads(line)
                row["fp"] = set(row.get("fp", []))
                rows.append(row)
            except ValueError:
                continue
    return rows


def record(workspace: str, name: str, fp: set, result: str, note: str = "", source: str = "") -> None:
    """기록 한 줄을 더한다. source 는 소스 파일 경로 (나중에 '달라진 줄' 을 보여 줄 때 읽는다)."""
    store = history_path()
    if not store or not fp:
        return
    os.makedirs(os.path.dirname(store) or ".", exist_ok=True)
    row = {"time": time.strftime("%Y-%m-%d %H:%M"), "workspace": os.path.abspath(workspace), "file": name,
           "path": os.path.abspath(source) if source else "", "result": result, "note": note, "fp": sorted(fp)}
    lines = []
    if os.path.exists(store):
        with open(store, encoding="utf-8") as f:
            lines = f.read().splitlines()[-(MAX_HISTORY - 1):]
    lines.append(json.dumps(row, ensure_ascii=False))
    with open(store, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def search(fp: set, history: list[dict], top: int = 3, threshold: float = SHOW, skip: str | None = None) -> list:
    """[(닮음, 기록)] 높은 순. 같은 작업 폴더(skip)는 뺀다."""
    found = [(similarity(fp, row["fp"]), row) for row in history if row.get("workspace") != skip]
    found = [(s, row) for s, row in found if s >= threshold]
    found.sort(key=lambda x: -x[0])
    best = {}
    for s, row in found:   # 같은 작업 폴더·파일은 가장 닮은 한 번만
        best.setdefault((row.get("workspace"), row.get("file")), (s, row))
    return list(best.values())[:top]


def describe(score: float, row: dict) -> str:
    text = f"{row.get('file')} ({score * 100:.0f}% 닮음, {row.get('time')}) — {row.get('result')}"
    if row.get("note"):
        text += f" · 메모: {row['note']}"
    return text + f" · {row.get('workspace')}"


def _norm(line: str) -> str:
    return " ".join(tokens(line))


def changed_lines(text: str, past_path: str, limit: int = 6) -> list[tuple[int, str]]:
    """예전 소스와 비교해 지금 소스에서 달라졌거나 새로 생긴 줄 [(줄 번호, 원문)]. 예전 파일이 없으면 빈 list.

    변수 이름·숫자는 지우고 비교하므로, 이름만 바꾼 줄은 '같은 줄' 이다. 남는 것은 구조가 바뀐 줄이다.
    """
    try:
        with open(past_path, encoding="utf-8", errors="replace") as f:
            past = f.read()
    except OSError:
        return []
    now_lines = text.splitlines()
    now = [(i + 1, line) for i, line in enumerate(now_lines) if _norm(line)]
    old = [_norm(line) for line in past.splitlines() if _norm(line)]
    matcher = difflib.SequenceMatcher(None, old, [_norm(line) for _, line in now], autojunk=False)
    out = []
    for op, _, _, j1, j2 in matcher.get_opcodes():
        if op in ("replace", "insert"):
            out += [(now[j][0], now[j][1].strip()) for j in range(j1, j2)]
    return out[:limit]
