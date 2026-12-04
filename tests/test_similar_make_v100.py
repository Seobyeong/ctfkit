"""이 문제 본 적 있음(similar)과 출제 모드(make)."""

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
