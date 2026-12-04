"""ctfkit make: 출제 모드. 약점을 골라 RSA 연습 문제를 만든다 (소스 + 출력 파일 + 정답).

  make rsa --weak fermat            가까운 소수
  make rsa --weak random            약점을 숨긴 무작위 문제 (무엇인지 맞혀 보기)
  make rsa --list                   약점 목록

ctfkit 이 아는 공격의 전제 조건을 뒤집어 "그 전제가 성립하는 문제" 를 만든다. 같은 약점도 소스 모양이 매번 다르다.
만든 폴더를 `ctfkit start <폴더>` 로 풀어 보거나, 직접 풀고 폴더 옆의 <폴더>-정답.md 로 확인한다.
"""

import os
import random

from ctfkit import maker
from ctfkit.registry import TransformError

GUI_HINTS = {
    "make": {
        "label": "연습 문제 만들기",
        "order": 95,
        "group": "작업",
        "desc": "약점을 골라 RSA 연습 문제(소스·출력·정답)를 만듭니다. 무작위로 고르면 약점을 맞혀 보는 연습이 됩니다.",
        "actions": {"rsa": "RSA"},
        "fields": {
            "weak": {"label": "약점"},
            "out": {"label": "만들 폴더"},
            "seed": {"label": "시드 (같은 값이면 같은 문제)"},
        },
    },
}


def register(subparsers):
    p = subparsers.add_parser("make", help="출제 모드: 약점을 골라 연습 문제 생성 (소스·출력·정답)")
    actions = p.add_subparsers(dest="action", required=True, metavar="<kind>")
    r = actions.add_parser("rsa", help="RSA 연습 문제")
    r.add_argument("--weak", default="random", choices=list(maker.WEAKNESSES) + ["random"],
                   help="약점 (기본 random: 무엇인지 숨김)")
    r.add_argument("--out", help="만들 폴더 (기본: practice-<약점 또는 random>-<시드>)")
    r.add_argument("--seed", type=int, help="시드 (기본: 무작위)")
    r.add_argument("--prefix", default="flag", help="플래그 앞부분 (기본 flag → flag{...})")
    r.add_argument("--list", action="store_true", help="약점 목록만 보기")
    r.set_defaults(func=_rsa)


def _rsa(args):
    if args.list:
        for name, (attack, why) in maker.WEAKNESSES.items():
            print(f"{name:<13} {attack or '-':<16} {why}")
        return 0
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(1 << 30)
    hidden = args.weak == "random"
    weak = random.Random(seed).choice(maker.PRACTICE) if hidden else args.weak
    problem = maker.make_problem(weak, seed, args.prefix)
    out = args.out or f"practice-{'random' if hidden else weak}-{seed}"
    if os.path.exists(out) and os.listdir(out):
        raise TransformError(f"폴더가 비어 있지 않습니다: {out}")
    os.makedirs(out, exist_ok=True)
    # 정답은 폴더 밖(옆)에 둔다. 안에 두면 start 가 정답 파일에서 플래그를 '찾는다'
    answer = os.path.normpath(out) + "-정답.md"
    for path, text in ((os.path.join(out, "chall.py"), problem.source),
                       (os.path.join(out, "output.txt"), problem.output), (answer, problem.answer())):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print(f"문제를 만들었습니다: {out}  (chall.py · output.txt)")
    print(f"약점: {'숨김 - 소스를 보고 맞혀 보세요' if hidden else maker.WEAKNESSES[weak][0] or '없음 (대조군)'}")
    print(f"정답: {answer}  (풀기 전에 열지 마세요)")
    print(f"풀어 보기: ctfkit start {out}")
    return 0
