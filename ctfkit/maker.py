"""출제 모드: 약점을 하나 골라 RSA 연습 문제(소스 + 출력 파일 + 정답)를 만든다.

ctfkit 은 공격마다 전제 조건을 안다(brief.py). 그 지식을 뒤집어 "이 전제가 성립하는 문제" 를 만든다.
같은 약점도 소스 모양을 여러 가지로 바꾼다 (변수 이름, 소수를 만드는 방법, e 를 적는 방법, 쓸모없는 코드).
그래서 bench/soundness.py 가 이 생성기로 수천 문제를 만들어, ctfkit 의 '제외' 가 정답 공격을 지운 적이 있는지 검사한다.

  make_problem("fermat", seed) → Problem(source, output, flag, weak, 설명)

모든 값은 seed 로 정해진다 (같은 seed → 같은 문제). 외부 라이브러리 없이 소수를 만든다.
"""

import random
from dataclasses import dataclass

from ctfkit import rsautil

# 약점 → (공격 이름(brief.py 의 Verdict.attack 과 같음), 설명)
WEAKNESSES = {
    "fermat": ("페르마 (가까운 소수)", "두 소수가 너무 가깝다: a = ⌈√n⌉ 부터 a² - n 이 제곱수가 될 때까지 늘리면 p, q 가 나온다."),
    "small-e": ("작은 e (e제곱근)", "e 가 작고 패딩이 없어 m^e 가 n 보다 작다: c 의 e제곱근이 곧 m 이다."),
    "wiener": ("비너 (작은 d)", "비밀 지수 d 가 n^0.25/3 보다 작다: e/n 의 연분수 근사에서 d 가 나온다."),
    "small-factor": ("작은 소인수", "소수 하나가 아주 작다: 시험 나눗셈으로 바로 나뉜다."),
    "shared-prime": ("공통 소인수", "두 n 이 소수 하나를 같이 쓴다: gcd(n1, n2) 가 그 소수다."),
    "none": ("", "약점 없음 (대조군): 서로 다른 큰 소수, e = 65537. 풀리면 안 된다."),
}
RSA = list(WEAKNESSES)
# 블록 암호 (서버 문제: 입력을 받아 응답한다). 출력 파일 대신 서버에 접속해 푼다 (ctfkit serve 로 띄울 수 있음)
WEAKNESSES.update({
    "ecb-oracle": ("ECB 한 바이트씩 복구", "ECB 로 (내 입력 + 플래그) 를 암호화해 돌려준다: 입력 길이를 한 바이트씩 줄이며 블록을 맞춰 보면 "
                   "플래그가 한 글자씩 나온다."),
    "padding-oracle": ("패딩 오라클", "CBC 복호화 뒤 패딩이 맞는지를 응답으로 알려 준다: 마지막 바이트부터 패딩이 맞도록 앞 블록을 바꿔 보면 "
                       "평문이 나온다."),
    "cbc-flip": ("CBC 비트 플립", "CBC 암호문의 앞 블록 바이트를 XOR 로 바꾸면 다음 블록 평문의 같은 위치가 그만큼 바뀐다: "
                 "admin=0 을 admin=1 로."),
})
AES_WEAK = [w for w in WEAKNESSES if w not in RSA]
PRACTICE = [w for w in RSA if w != "none"]
# 입력을 받는 방법. '입력이 없다' 는 판단이 이 모양들에서 틀리지 않는지 퍼징이 검사한다
INPUT_STYLES = ["input()", "sys.stdin", "raw_input (파이썬 2)", "socketserver", "flask 경로", "flask request",
                "fastapi 인자", "sys.argv"]
WEB_STYLES = {"flask 경로", "flask request", "fastapi 인자"}
STDIN_STYLES = ["input()", "sys.stdin"]   # make aes 가 만드는 모양 (ctfkit serve 로 바로 띄울 수 있음)


@dataclass
class Problem:
    weak: str
    source: str
    output: str
    flag: str
    variant: str      # 소스 모양 (퍼징 보고서에서 어떤 모양이 문제였는지 보려고)
    server: bool = False   # 서버 문제 (출력 파일 없음, 접속해서 푼다)
    web: bool = False      # 웹 서버 모양

    @property
    def attack(self) -> str:
        return WEAKNESSES[self.weak][0]

    def answer(self) -> str:
        name, why = WEAKNESSES[self.weak]
        how = ("확인: `ctfkit serve <이 폴더>/chall.py --flag '<위 플래그>'` 로 띄우고 접속해 풀어 보세요 (pycryptodome 필요)."
               if self.server else "확인: `ctfkit start <이 폴더>` 또는 `ctfkit rsa` 명령으로 직접 풀어 보세요.")
        return (f"# 정답 (풀기 전에 열지 마세요)\n\n- 플래그: `{self.flag}`\n- 약점: {name or '없음'}\n- 풀이: {why}\n"
                f"- 소스 모양: {self.variant}\n\n{how}\n")


def _prime(rng: random.Random, bits: int) -> int:
    while True:
        n = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if rsautil.is_probable_prime(n):
            return n


def _next_prime(n: int) -> int:
    n += 1 if n % 2 == 0 else 2   # 다음 홀수
    while not rsautil.is_probable_prime(n):
        n += 2
    return n


_WORDS = ["rsa", "prime", "small", "close", "math", "easy", "warmup", "baby", "crypto", "number", "secret", "flag"]


def _flag(rng: random.Random, prefix: str) -> str:
    words = rng.sample(_WORDS, 3)
    return f"{prefix}{{{'_'.join(words)}_{rng.getrandbits(24):06x}}}"


# ---------------------------------------------------------------- 소스 조각

_IMPORTS = [
    "from Crypto.Util.number import getPrime, bytes_to_long, inverse",
    "from Crypto.Util.number import *",
    "from Crypto.Util.number import getPrime, bytes_to_long, inverse, isPrime",
]
_NOISE = [
    "",
    "\n\ndef banner():\n    print(\"=== RSA warmup ===\")\n",
    "\n# TODO: 나중에 패딩 추가\n",
    "\n\ndef unused(x):\n    return x * 2 + 1\n",
]


def _names(rng: random.Random) -> tuple[str, str, str]:
    return rng.choice([("n", "e", "c"), ("N", "e", "ct"), ("n", "e", "enc"), ("modulus", "e", "c")])


def _header(rng: random.Random) -> str:
    return rng.choice(_IMPORTS) + "\n\nFLAG = open(\"flag.txt\", \"rb\").read().strip()\nm = bytes_to_long(FLAG)\n" + rng.choice(_NOISE)


def _footer(names, extra: str = "") -> str:
    n, e, c = names
    return f"\nprint(f\"{n} = {{{n}}}\")\nprint(f\"{e} = {{{e}}}\")\nprint(f\"{c} = {{{c}}}\")\n{extra}"


def make_problem(weak: str, seed: int, prefix: str = "flag", style: str | None = None) -> Problem:
    if weak not in WEAKNESSES:
        raise ValueError(f"모르는 약점: {weak} (가능: {', '.join(WEAKNESSES)})")
    rng = random.Random(f"{weak}:{seed}")
    flag = _flag(rng, prefix)
    if weak in AES_WEAK:
        return _aes(weak, rng, flag, style or rng.choice(INPUT_STYLES))
    m = int.from_bytes(flag.encode(), "big")
    return {"fermat": _fermat, "small-e": _small_e, "wiener": _wiener, "small-factor": _small_factor,
            "shared-prime": _shared, "none": _none}[weak](rng, m, flag)


def _out(names, n, e, c) -> str:
    return f"{names[0]} = {n}\n{names[1]} = {e}\n{names[2]} = {c}\n"


def _fermat(rng, m, flag) -> Problem:
    names = _names(rng)
    nn, ee, cc = names
    p = _prime(rng, 512)
    variant = rng.choice(["next_prime", "p+2 반복", "함수 안", "작은 간격 더하기", "목록에 이어 붙이기"])
    if variant == "next_prime":
        body = f"from gmpy2 import next_prime\n\np = getPrime(512)\nq = int(next_prime(p))\n"
        q = _next_prime(p)
    elif variant == "p+2 반복":
        body = "p = getPrime(512)\nq = p + 2\nwhile not isPrime(q):\n    q += 2\n"
        q = _next_prime(p)
    elif variant == "함수 안":
        body = ("from sympy import nextprime\n\n\ndef keygen():\n    p = getPrime(512)\n    q = nextprime(p)\n"
                "    return p, q\n\n\np, q = keygen()\n")
        q = _next_prime(p)
    elif variant == "작은 간격 더하기":
        gap = rng.randrange(2, 1 << 16)
        body = (f"from gmpy2 import next_prime\n\np = getPrime(512)\nq = int(next_prime(p + {gap}))  "
                f"# 두 번째 소수는 가까이서 찾는다\n")
        q = _next_prime(p + gap)
    else:
        body = "from gmpy2 import next_prime\n\nprimes = [getPrime(512)]\nprimes.append(int(next_prime(primes[0])))\np, q = primes\n"
        q = _next_prime(p)
    n, e = p * q, 65537
    c = pow(m, e, n)
    src = _header(rng) + "\n" + body + f"{nn} = p * q\n{ee} = 65537\n{cc} = pow(m, {ee}, {nn})\n" + _footer(names)
    return Problem("fermat", src, _out(names, n, e, c), flag, variant)


def _small_e(rng, m, flag) -> Problem:
    names = _names(rng)
    nn, ee, cc = names
    p, q = _prime(rng, 1024), _prime(rng, 1024)
    n, e = p * q, rng.choice([3, 5])
    variant = rng.choice(["e 상수", "pow 에 바로", "e 를 두 번 넣음", "16진수"])
    if variant == "e 상수":
        body = f"p = getPrime(1024)\nq = getPrime(1024)\n{nn} = p * q\n{ee} = {e}\n{cc} = pow(m, {ee}, {nn})\n"
    elif variant == "pow 에 바로":
        body = f"p, q = getPrime(1024), getPrime(1024)\n{nn} = p * q\n{cc} = pow(m, {e}, {nn})\n{ee} = {e}\n"
    elif variant == "e 를 두 번 넣음":   # 처음엔 65537 이었다가 '빠르게' 바꿈: e 하나만 보면 틀린 제외를 한다
        body = (f"{ee} = 65537\np = getPrime(1024)\nq = getPrime(1024)\n{nn} = p * q\n"
                f"{ee} = {e}  # 암호화를 빠르게\n{cc} = pow(m, {ee}, {nn})\n")
    else:
        body = f"p = getPrime(1024)\nq = getPrime(1024)\n{nn} = p * q\n{ee} = {hex(e)}\n{cc} = pow(m, {ee}, {nn})\n"
    c = pow(m, e, n)
    return Problem("small-e", _header(rng) + "\n" + body + _footer(names), _out(names, n, e, c), flag, variant)


def _wiener(rng, m, flag) -> Problem:
    names = _names(rng)
    nn, ee, cc = names
    while True:
        p, q = _prime(rng, 512), _prime(rng, 512)
        n, phi = p * q, (p - 1) * (q - 1)
        d = _prime(rng, 240)
        try:
            e = rsautil.modinv(d, phi)
        except ValueError:
            continue
        break
    variant = rng.choice(["d 를 소수로", "d 를 난수로", "pow(-1)"])
    if variant == "d 를 소수로":
        body = (f"p = getPrime(512)\nq = getPrime(512)\n{nn} = p * q\nphi = (p - 1) * (q - 1)\nd = getPrime(240)\n"
                f"{ee} = inverse(d, phi)\n")
    elif variant == "d 를 난수로":
        body = (f"import random\n\np = getPrime(512)\nq = getPrime(512)\n{nn} = p * q\nphi = (p - 1) * (q - 1)\n"
                f"while True:\n    d = random.getrandbits(240) | 1\n    try:\n        {ee} = inverse(d, phi)\n        break\n"
                f"    except ValueError:\n        pass\n")
    else:
        body = (f"p, q = getPrime(512), getPrime(512)\n{nn} = p * q\nd = getPrime(240)\n"
                f"{ee} = pow(d, -1, (p - 1) * (q - 1))\n")
    c = pow(m, e, n)
    src = _header(rng) + "\n" + body + f"{cc} = pow(m, {ee}, {nn})\n" + _footer(names)
    return Problem("wiener", src, _out(names, n, e, c), flag, variant)


def _small_factor(rng, m, flag) -> Problem:
    names = _names(rng)
    nn, ee, cc = names
    small = rng.choice([12, 14, 16])
    p, q = _prime(rng, small), _prime(rng, 1024)
    variant = rng.choice(["비트 수 상수", "순서 바꿈", "비트 수 변수"])
    if variant == "비트 수 상수":
        body = f"p = getPrime({small})\nq = getPrime(1024)\n{nn} = p * q\n"
    elif variant == "순서 바꿈":
        body = f"q = getPrime(1024)\np = getPrime({small})  # 키 생성을 빠르게\n{nn} = q * p\n"
    else:
        body = f"BITS = [{small}, 1024]\np, q = [getPrime(b) for b in BITS]\n{nn} = p * q\n"
    n = p * q
    e = 65537
    c = pow(m, e, n)
    src = _header(rng) + "\n" + body + f"{ee} = 65537\n{cc} = pow(m, {ee}, {nn})\n" + _footer(names)
    return Problem("small-factor", src, _out(names, n, e, c), flag, variant)


def _shared(rng, m, flag) -> Problem:
    p, q1, q2 = _prime(rng, 512), _prime(rng, 512), _prime(rng, 512)
    n1, n2, e = p * q1, p * q2, 65537
    half = len(flag) // 2
    m1, m2 = (int.from_bytes(flag[:half].encode(), "big"), int.from_bytes(flag[half:].encode(), "big"))
    c1, c2 = pow(m1, e, n1), pow(m2, e, n2)
    variant = rng.choice(["소수 재사용", "함수 기본값"])
    if variant == "소수 재사용":
        body = ("p = getPrime(512)\nn1 = p * getPrime(512)\nn2 = p * getPrime(512)  # 소수 만들기가 느려서 하나는 재사용\n")
    else:
        body = ("SHARED = getPrime(512)\n\n\ndef keygen(p=SHARED):\n    return p * getPrime(512)\n\n\n"
                "n1 = keygen()\nn2 = keygen()\n")
    src = (rng.choice(_IMPORTS) + "\n\nFLAG = open(\"flag.txt\", \"rb\").read().strip()\nhalf = len(FLAG) // 2\n"
           + body + "e = 65537\nc1 = pow(bytes_to_long(FLAG[:half]), e, n1)\nc2 = pow(bytes_to_long(FLAG[half:]), e, n2)\n"
           + "print(f\"n1 = {n1}\")\nprint(f\"c1 = {c1}\")\nprint(f\"n2 = {n2}\")\nprint(f\"c2 = {c2}\")\nprint(f\"e = {e}\")\n")
    out = f"n1 = {n1}\nc1 = {c1}\nn2 = {n2}\nc2 = {c2}\ne = {e}\n"
    return Problem("shared-prime", src, out, flag, variant)


def _none(rng, m, flag) -> Problem:
    names = _names(rng)
    nn, ee, cc = names
    p, q = _prime(rng, 512), _prime(rng, 512)
    n, e = p * q, 65537
    variant = rng.choice(["기본", "목록으로"])
    if variant == "기본":
        body = f"p = getPrime(512)\nq = getPrime(512)\n"
    else:
        body = f"p, q = [getPrime(512) for _ in range(2)]\n"
    c = pow(m, e, n)
    src = _header(rng) + "\n" + body + f"{nn} = p * q\n{ee} = 65537\n{cc} = pow(m, {ee}, {nn})\n" + _footer(names)
    return Problem("none", src, _out(names, n, e, c), flag, variant)


# ---------------------------------------------------------------- 블록 암호 (서버 문제)

_AES_HEAD = """from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os
{extra}
KEY = os.urandom(16)
FLAG = open("flag", "rb").read().strip()
"""

_AES_CORE = {
    "ecb-oracle": """

def handle(data):
    pt = bytes.fromhex(data)
    return AES.new(KEY, AES.MODE_ECB).encrypt(pad(pt + FLAG, 16)).hex()
""",
    "padding-oracle": """

def secret():
    iv = os.urandom(16)
    return (iv + AES.new(KEY, AES.MODE_CBC, iv).encrypt(pad(FLAG, 16))).hex()


def handle(data):
    raw = bytes.fromhex(data)
    try:
        unpad(AES.new(KEY, AES.MODE_CBC, raw[:16]).decrypt(raw[16:]), 16)
        return "ok"
    except ValueError:
        return "bad padding"
""",
    "cbc-flip": """

def token():
    iv = os.urandom(16)
    return (iv + AES.new(KEY, AES.MODE_CBC, iv).encrypt(pad(b"admin=0;user=guest", 16))).hex()


def handle(data):
    raw = bytes.fromhex(data)
    pt = unpad(AES.new(KEY, AES.MODE_CBC, raw[:16]).decrypt(raw[16:]), 16)
    if b"admin=1" in pt:
        return FLAG.decode()
    return "you are not admin"
""",
}
_GREETING = {"ecb-oracle": 'print("hex 를 보내면 (입력 + 플래그) 를 암호화해 준다")',
             "padding-oracle": 'print("암호문:", secret())',
             "cbc-flip": 'print("토큰:", token())'}

_STYLE = {
    "input()": ("", """
{greet}
while True:
    print(handle(input("> ")), flush=True)
"""),
    "sys.stdin": ("import sys", """
{greet}
for line in sys.stdin:
    print(handle(line.strip()), flush=True)
"""),
    "raw_input (파이썬 2)": ("", """
{greet}
while True:
    print(handle(raw_input("> ")))
"""),
    "socketserver": ("import socketserver", """

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            line = self.rfile.readline().strip().decode()
            if not line:
                break
            self.wfile.write((handle(line) + "\\n").encode())


socketserver.ThreadingTCPServer(("0.0.0.0", 1337), Handler).serve_forever()
"""),
    "flask 경로": ("from flask import Flask\napp = Flask(__name__)", """

@app.route("/q/<data>")
def query(data):
    return handle(data)
"""),
    "flask request": ("from flask import Flask, request\napp = Flask(__name__)", """

@app.route("/q")
def query():
    return handle(request.args.get("data", ""))
"""),
    "fastapi 인자": ("from fastapi import FastAPI\napp = FastAPI()", """

@app.get("/q")
def query(data: str):
    return handle(data)
"""),
    "sys.argv": ("import sys", """
print(handle(sys.argv[1]))
"""),
}


def _aes(weak: str, rng, flag: str, style: str) -> Problem:
    extra, tail = _STYLE[style]
    src = _AES_HEAD.format(extra=extra) + _AES_CORE[weak] + rng.choice(_NOISE) + tail.format(greet=_GREETING[weak])
    return Problem(weak, src, "", flag, style, server=True, web=style in WEB_STYLES)
