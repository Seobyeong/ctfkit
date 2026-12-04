"""이 문제 본 적 있음(similar)과 출제 모드(make)."""

import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ctfkit import brief, maker, similar  # noqa: E402
from ctfkit.cli import main  # noqa: E402

BASE = '''from Crypto.Util.number import getPrime, bytes_to_long

FLAG = open("flag.txt", "rb").read()
m = bytes_to_long(FLAG)

p = getPrime(512)
q = getPrime(512)
n = p * q
e = 65537
c = pow(m, e, n)

print(f"n = {n}")
print(f"e = {e}")
print(f"c = {c}")
'''
RENAMED = BASE.replace("FLAG", "SECRET").replace("m =", "msg =").replace("(m,", "(msg,").replace("512", "1024")
TWISTED = BASE.replace("q = getPrime(512)", "q = next_prime(p)").replace("bytes_to_long\n", "bytes_to_long\nfrom gmpy2 import next_prime\n", 1)


@pytest.fixture
def history(tmp_path, monkeypatch):
    path = tmp_path / "history.jsonl"
    monkeypatch.setenv("CTFKIT_HISTORY", str(path))
    monkeypatch.setenv("CTFKIT_AGENT", "0")
    for k in ("CLAUDECODE", "AI_AGENT"):
        monkeypatch.delenv(k, raising=False)
    return path


def test_fingerprint_ignores_names_and_values():
    assert similar.similarity(similar.fingerprint(BASE), similar.fingerprint(RENAMED)) == 1.0
    assert 0.6 < similar.similarity(similar.fingerprint(BASE), similar.fingerprint(TWISTED)) < 1.0
    assert similar.fingerprint("x = 1") == set()   # 너무 짧으면 비교하지 않는다


def test_changed_lines_point_at_the_twist(tmp_path):
    old = tmp_path / "old.py"
    old.write_text(BASE, encoding="utf-8")
    changed = [text for _, text in similar.changed_lines(TWISTED, str(old))]
    assert "q = next_prime(p)" in changed
    assert all("print" not in t and "getPrime(512)" != t for t in changed)
    assert similar.changed_lines(RENAMED, str(old)) == []   # 이름·숫자만 바뀐 줄은 같은 줄


def test_start_remembers_and_shows_similar_problem(tmp_path, history, capsys):
    for name, text in (("one", BASE), ("two", TWISTED)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "chall.py").write_text(text, encoding="utf-8")
    main(["start", str(tmp_path / "one"), "--root", str(tmp_path / "ws")])
    capsys.readouterr()
    main(["start", str(tmp_path / "two"), "--root", str(tmp_path / "ws")])
    out = capsys.readouterr().out
    assert "닮은 문제: files/chall.py ↔ files/chall.py" in out and "달라진 줄 L8: q = next_prime(p)" in out
    agents = (tmp_path / "ws" / "two" / "AGENTS.md").read_text(encoding="utf-8")
    assert "## 예전에 본 닮은 문제" in agents and "`q = next_prime(p)`" in agents
    assert "DH{" not in history.read_text(encoding="utf-8")


def test_similar_command_add_and_search(tmp_path, history, capsys):
    old = tmp_path / "old.py"
    old.write_text(BASE, encoding="utf-8")
    new = tmp_path / "new.py"
    new.write_text(TWISTED, encoding="utf-8")
    assert main(["similar", str(new)]) == 1
    assert main(["similar", str(old), "--add", "--note", "그냥 RSA"]) == 0
    capsys.readouterr()
    assert main(["similar", str(new)]) == 0
    out = capsys.readouterr().out
    assert "메모: 그냥 RSA" in out and "q = next_prime(p)" in out


def test_history_off_means_nothing_written(tmp_path, capsys):
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "chall.py").write_text(BASE, encoding="utf-8")
    main(["start", str(tmp_path / "c"), "--root", str(tmp_path / "ws")])   # conftest: CTFKIT_HISTORY=none
    assert "닮은 문제" not in capsys.readouterr().out


@pytest.mark.parametrize("weak", list(maker.WEAKNESSES))
def test_make_problem_is_solvable_and_never_excludes_its_own_attack(weak):
    for seed in range(3):
        p = maker.make_problem(weak, seed)
        sb = brief.analyze_source(p.source, "chall.py")
        assert sb is not None
        assert p.attack not in [v.attack for v in sb.excluded]
        if p.server:
            continue   # 서버 문제는 값으로 풀지 않는다 (test_server_problems_* 참고)
        store, origins = {}, {}
        brief.merge_values(store, origins, brief.extract_values(p.output), "output.txt")
        _, plain = brief.try_rsa(store, sb.e)
        if weak == "none":
            assert plain is None
        else:
            assert plain is not None and p.flag.encode() in plain


def test_make_command_hides_answer_outside_the_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["make", "rsa", "--weak", "fermat", "--seed", "1", "--out", "prob"]) == 0
    assert sorted(p.name for p in (tmp_path / "prob").iterdir()) == ["chall.py", "output.txt"]
    answer = (tmp_path / "prob-정답.md").read_text(encoding="utf-8")
    assert "페르마" in answer
    capsys.readouterr()
    assert main(["start", "prob", "--root", str(tmp_path / "ws")]) == 0
    assert "RSA 페르마" in capsys.readouterr().out
    assert main(["make", "rsa", "--out", "prob"]) == 2   # 비어 있지 않은 폴더에는 만들지 않는다


@pytest.mark.parametrize("weak", maker.AES_WEAK)
@pytest.mark.parametrize("style", maker.INPUT_STYLES)
def test_server_problems_keep_their_attack_for_every_input_style(weak, style):
    """퍼징이 찾은 틀린 제외: raw_input, sys.argv, Flask 경로 인자, FastAPI 함수 인자를 '입력 없음' 으로 봤다."""
    p = maker.make_problem(weak, 0, style=style)
    sb = brief.analyze_source(p.source, "chall.py")
    excluded = [v.attack for v in sb.excluded]
    assert p.attack not in excluded
    if not p.web:
        assert "nc 접속 클라이언트" not in excluded


def test_korean_text_in_source_is_still_analyzed(tmp_path, capsys, monkeypatch):
    """한글 주석·출력이 있는 소스를 '알 수 없음' 으로 보고 분석을 건너뛰던 버그 (퍼징에서 360개 중 159개)."""
    monkeypatch.setenv("CTFKIT_AGENT", "0")
    src = '# 서버: 입력과 플래그를 같이 암호화한다\n' + maker.make_problem("ecb-oracle", 1, style="input()").source
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "chall.py").write_text(src, encoding="utf-8")
    main(["start", str(tmp_path / "c"), "--root", str(tmp_path / "ws")])
    out = capsys.readouterr().out
    assert "소스 Python" in out and "후보 ECB 한 바이트씩 복구" in out
    assert "다음: serve files/chall.py" in out   # 입력을 받는 파이썬 소스는 로컬 서버로 띄울 수 있다


def test_make_aes_writes_only_source_and_answer(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["make", "aes", "--weak", "cbc-flip", "--seed", "2", "--out", "srv"]) == 0
    assert [p.name for p in (tmp_path / "srv").iterdir()] == ["chall.py"]
    out = capsys.readouterr().out
    assert "ctfkit serve" in out and "CBC 비트 플립" in out
    assert "admin=0;user=guest" in (tmp_path / "srv" / "chall.py").read_text(encoding="utf-8")   # IV 로 뒤집을 수 있는 자리


def test_made_problem_is_remembered_and_hidden_weakness_not_leaked(tmp_path, monkeypatch, capsys):
    """연습 문제를 기록해 두면, 닮은 실제 문제를 start 할 때 '연습했던 문제' 로 연결된다. 숨긴 약점은 기록에도 숨긴다."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CTFKIT_HISTORY", str(tmp_path / "history.jsonl"))
    monkeypatch.setenv("CTFKIT_AGENT", "0")
    assert main(["make", "rsa", "--weak", "fermat", "--seed", "3", "--out", "shown"]) == 0
    assert main(["make", "rsa", "--seed", "4", "--out", "hidden"]) == 0
    rows = similar.load()
    assert len(rows) == 2 and "페르마" in rows[0]["result"] and "약점 숨김" in rows[1]["result"]
    hidden_weak = maker.WEAKNESSES[random.Random(4).choice(maker.PRACTICE)][0]
    assert hidden_weak not in rows[1]["result"]
    # 같은 약점, 다른 시드 = 이름·숫자가 다른 '실제 문제'
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "chall.py").write_text(maker.make_problem("fermat", 3, prefix="DH").source, encoding="utf-8")
    capsys.readouterr()
    main(["start", "real", "--root", str(tmp_path / "ws")])
    assert "연습 문제 (RSA, 페르마" in capsys.readouterr().out
