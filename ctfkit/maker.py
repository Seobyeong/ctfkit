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
PRACTICE = [w for w in WEAKNESSES if w != "none"]


@dataclass
class Problem:
    weak: str
    source: str
    output: str
    flag: str
    variant: str      # 소스 모양 (퍼징 보고서에서 어떤 모양이 문제였는지 보려고)

    @property
    def attack(self) -> str:
        return WEAKNESSES[self.weak][0]

    def answer(self) -> str:
        name, why = WEAKNESSES[self.weak]
        return (f"# 정답 (풀기 전에 열지 마세요)\n\n- 플래그: `{self.flag}`\n- 약점: {name or '없음'}\n- 풀이: {why}\n"
                f"- 소스 모양: {self.variant}\n\n확인: `ctfkit start <이 폴더>` 또는 `ctfkit rsa` 명령으로 직접 풀어 보세요.\n")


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


def make_problem(weak: str, seed: int, prefix: str = "flag") -> Problem:
    if weak not in WEAKNESSES:
        raise ValueError(f"모르는 약점: {weak} (가능: {', '.join(WEAKNESSES)})")
    rng = random.Random(f"{weak}:{seed}")
    flag = _flag(rng, prefix)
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
